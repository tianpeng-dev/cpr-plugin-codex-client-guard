use std::{
    collections::VecDeque,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use gateway_plugin_sdk::{
    ErrorCode, PluginFault,
    call::host::{STATE_GET, STATE_PUT, StateGetRequest, StateGetResult, StatePutRequest, StatePutResult},
    client::{HostClient, SessionError},
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock};

use crate::config::DynamicRules;

pub const STATE_NAMESPACE: &str = "guard";
pub const AUDIT_STATE_KEY: &str = "audit";
pub const RULES_STATE_KEY: &str = "rules";
pub const MAX_RECENT_EVENTS: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    pub timestamp_ms: u64,
    pub action: String,
    pub reason: String,
    pub category: String,
    pub client_key_id: String,
    pub provider: Option<String>,
    pub account_id: Option<String>,
    pub model: Option<String>,
    pub endpoint: String,
    pub transport: String,
    pub user_agent: String,
    pub originator: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AuditSnapshot {
    pub total_checked: u64,
    pub total_allowed: u64,
    pub total_blocked: u64,
    pub total_dry_run: u64,
    pub recent: Vec<AuditEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuditStateDoc {
    kind: String,
    total_checked: u64,
    total_allowed: u64,
    total_blocked: u64,
    total_dry_run: u64,
    recent: Vec<AuditEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RulesStateDoc {
    kind: String,
    extra_allowed_ua_prefixes: Vec<String>,
    extra_blocked_ua_prefixes: Vec<String>,
}

struct AuditMemory {
    hydrated: bool,
    version: Option<u64>,
    total_checked: u64,
    total_allowed: u64,
    total_blocked: u64,
    total_dry_run: u64,
    recent: VecDeque<AuditEvent>,
}

impl Default for AuditMemory {
    fn default() -> Self {
        Self {
            hydrated: false,
            version: None,
            total_checked: 0,
            total_allowed: 0,
            total_blocked: 0,
            total_dry_run: 0,
            recent: VecDeque::with_capacity(MAX_RECENT_EVENTS),
        }
    }
}

struct RulesMemory {
    hydrated: bool,
    version: Option<u64>,
    rules: DynamicRules,
}

impl Default for RulesMemory {
    fn default() -> Self {
        Self {
            hydrated: false,
            version: None,
            rules: DynamicRules::default(),
        }
    }
}

/// Manages in-memory fast reads plus persisted `host.state` backing for audit & dynamic rules.
#[derive(Clone, Default)]
pub struct GuardStore {
    audit: Arc<Mutex<AuditMemory>>,
    rules: Arc<RwLock<RulesMemory>>,
    rules_write_lock: Arc<Mutex<()>>,
}

impl GuardStore {
    pub async fn get_rules(&self, host: &HostClient) -> DynamicRules {
        {
            let guard = self.rules.read().await;
            if guard.hydrated {
                return guard.rules.clone();
            }
        }
        let _write_lock = self.rules_write_lock.lock().await;
        {
            let guard = self.rules.read().await;
            if guard.hydrated {
                return guard.rules.clone();
            }
        }
        if let Ok(result) = state_get(host, RULES_STATE_KEY).await {
            let mut guard = self.rules.write().await;
            if let Some(record) = result.record
                && let Ok(doc) = serde_json::from_value::<RulesStateDoc>(record.value)
            {
                let mut rules = DynamicRules {
                    extra_allowed_ua_prefixes: doc.extra_allowed_ua_prefixes,
                    extra_blocked_ua_prefixes: doc.extra_blocked_ua_prefixes,
                };
                rules.normalize();
                guard.rules = rules;
                guard.version = Some(record.version);
            }
            guard.hydrated = true;
            return guard.rules.clone();
        }
        self.rules.read().await.rules.clone()
    }

    pub async fn save_rules(
        &self,
        host: &HostClient,
        mut rules: DynamicRules,
    ) -> Result<DynamicRules, PluginFault> {
        rules.normalize();
        let _write_lock = self.rules_write_lock.lock().await;

        // Always fetch latest version to avoid stale CAS conflicts.
        let current = state_get(host, RULES_STATE_KEY).await?;
        let expected_version = current.record.map(|r| r.version);

        let doc = RulesStateDoc {
            kind: "rules".to_owned(),
            extra_allowed_ua_prefixes: rules.extra_allowed_ua_prefixes.clone(),
            extra_blocked_ua_prefixes: rules.extra_blocked_ua_prefixes.clone(),
        };
        let value = serde_json::to_value(&doc)
            .map_err(|_| PluginFault::new(ErrorCode::Fault, "failed to encode rules state"))?;
        let put = state_put(host, RULES_STATE_KEY, value, expected_version).await?;

        let mut guard = self.rules.write().await;
        guard.rules = rules.clone();
        guard.version = Some(put.version);
        guard.hydrated = true;
        Ok(rules)
    }

    pub async fn record_allowed(&self, host: &HostClient) {
        let mut guard = self.audit.lock().await;
        hydrate_audit_locked(host, &mut guard).await;
        guard.total_checked = guard.total_checked.saturating_add(1);
        guard.total_allowed = guard.total_allowed.saturating_add(1);
        // Persist allowed counts periodically to minimize host.state write frequency on hot path.
        if guard.total_allowed.is_multiple_of(20) {
            let _ = persist_audit_locked(host, &mut guard).await;
        }
    }

    pub async fn record_flagged(&self, host: &HostClient, event: AuditEvent, is_dry_run: bool) {
        let mut guard = self.audit.lock().await;
        hydrate_audit_locked(host, &mut guard).await;
        guard.total_checked = guard.total_checked.saturating_add(1);
        if is_dry_run {
            guard.total_dry_run = guard.total_dry_run.saturating_add(1);
        } else {
            guard.total_blocked = guard.total_blocked.saturating_add(1);
        }
        if guard.recent.len() >= MAX_RECENT_EVENTS {
            guard.recent.pop_back();
        }
        guard.recent.push_front(event);
        let _ = persist_audit_locked(host, &mut guard).await;
    }

    pub async fn snapshot_audit(&self, host: &HostClient) -> AuditSnapshot {
        let mut guard = self.audit.lock().await;
        hydrate_audit_locked(host, &mut guard).await;
        AuditSnapshot {
            total_checked: guard.total_checked,
            total_allowed: guard.total_allowed,
            total_blocked: guard.total_blocked,
            total_dry_run: guard.total_dry_run,
            recent: guard.recent.iter().cloned().collect(),
        }
    }

    pub async fn clear_audit(&self, host: &HostClient) -> Result<AuditSnapshot, PluginFault> {
        let mut guard = self.audit.lock().await;
        hydrate_audit_locked(host, &mut guard).await;
        guard.total_checked = 0;
        guard.total_allowed = 0;
        guard.total_blocked = 0;
        guard.total_dry_run = 0;
        guard.recent.clear();
        persist_audit_locked(host, &mut guard).await?;
        Ok(AuditSnapshot::default())
    }
}

async fn hydrate_audit_locked(host: &HostClient, mem: &mut AuditMemory) {
    if mem.hydrated {
        return;
    }
    if let Ok(result) = state_get(host, AUDIT_STATE_KEY).await {
        if let Some(record) = result.record
            && let Ok(doc) = serde_json::from_value::<AuditStateDoc>(record.value)
        {
            mem.version = Some(record.version);
            mem.total_checked = doc.total_checked;
            mem.total_allowed = doc.total_allowed;
            mem.total_blocked = doc.total_blocked;
            mem.total_dry_run = doc.total_dry_run;
            mem.recent = doc.recent.into_iter().take(MAX_RECENT_EVENTS).collect();
        }
        mem.hydrated = true;
    }
}

async fn persist_audit_locked(
    host: &HostClient,
    mem: &mut AuditMemory,
) -> Result<(), PluginFault> {
    let doc = AuditStateDoc {
        kind: "audit".to_owned(),
        total_checked: mem.total_checked,
        total_allowed: mem.total_allowed,
        total_blocked: mem.total_blocked,
        total_dry_run: mem.total_dry_run,
        recent: mem.recent.iter().cloned().collect(),
    };
    let value = serde_json::to_value(&doc)
        .map_err(|_| PluginFault::new(ErrorCode::Fault, "failed to encode audit state"))?;

    match state_put(host, AUDIT_STATE_KEY, value.clone(), mem.version).await {
        Ok(res) => {
            mem.version = Some(res.version);
            Ok(())
        }
        Err(err) if err.code == ErrorCode::Conflict => {
            // Refresh version once and retry.
            let latest = state_get(host, AUDIT_STATE_KEY).await?;
            let expected = latest.record.map(|r| r.version);
            let res = state_put(host, AUDIT_STATE_KEY, value, expected).await?;
            mem.version = Some(res.version);
            Ok(())
        }
        Err(err) => Err(err),
    }
}

async fn state_get(host: &HostClient, key: &str) -> Result<StateGetResult, PluginFault> {
    let req = StateGetRequest {
        namespace: STATE_NAMESPACE.to_owned(),
        key: key.to_owned(),
    };
    let reply = host
        .call(
            STATE_GET,
            serde_json::to_value(&req)
                .map_err(|_| PluginFault::new(ErrorCode::Fault, "invalid state_get request"))?,
            Vec::new(),
        )
        .await
        .map_err(SessionError::into_plugin_fault)?;
    serde_json::from_value(reply.result)
        .map_err(|_| PluginFault::new(ErrorCode::Fault, "invalid state_get response"))
}

async fn state_put(
    host: &HostClient,
    key: &str,
    value: serde_json::Value,
    expected_version: Option<u64>,
) -> Result<StatePutResult, PluginFault> {
    let req = StatePutRequest {
        namespace: STATE_NAMESPACE.to_owned(),
        key: key.to_owned(),
        value,
        expected_version,
    };
    let reply = host
        .call(
            STATE_PUT,
            serde_json::to_value(&req)
                .map_err(|_| PluginFault::new(ErrorCode::Fault, "invalid state_put request"))?,
            Vec::new(),
        )
        .await
        .map_err(SessionError::into_plugin_fault)?;
    serde_json::from_value(reply.result)
        .map_err(|_| PluginFault::new(ErrorCode::Fault, "invalid state_put response"))
}

#[must_use]
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}
