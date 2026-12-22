//! 持久化完整策略并合并审计增量
use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use gateway_plugin_sdk::{
    ErrorCode, PluginFault,
    call::host::{
        STATE_DELETE, STATE_GET, STATE_PUT, StateDeleteRequest, StateDeleteResult, StateGetRequest,
        StateGetResult, StatePutRequest, StatePutResult,
    },
    client::{HostClient, SessionError},
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock};

use crate::config::{DynamicRules, GuardConfig};

const POLICY_NAMESPACE: &str = "policy51";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    config: GuardConfig,
    rules: DynamicRules,
}

async fn read_policy(
    host: &HostClient,
) -> Result<(Option<GuardConfig>, DynamicRules, Option<u64>), String> {
    let failure = |err: PluginFault| format!("读取策略失败，{}", err.message);
    if let Some(record) = state_get(host, POLICY_NAMESPACE, CURRENT_STATE_KEY)
        .await
        .map_err(failure)?
        .record
    {
        let policy: Policy =
            serde_json::from_value(record.value).map_err(|_| "已保存策略格式无效")?;
        return Ok((
            Some(policy.config.validated()?),
            policy.rules.validate_and_dedup()?,
            Some(record.version),
        ));
    }
    let (config, rules) = inherited(host).await?;
    Ok((config, rules, None))
}

// Legacy documents remain read-only. Each policy namespace has its own version.
pub async fn inherited(host: &HostClient) -> Result<(Option<GuardConfig>, DynamicRules), String> {
    let failure = |err: PluginFault| format!("读取继承策略失败，{}", err.message);
    if let Some(mut record) = state_get(host, "policy5", CURRENT_STATE_KEY)
        .await
        .map_err(failure)?
        .record
    {
        // Account IDs cannot identify calling clients. Never broaden an old selective policy.
        let c = record
            .value
            .get_mut("config")
            .and_then(|v| v.as_object_mut())
            .ok_or("旧策略格式无效")?;
        if c.remove("accountScope").as_ref().and_then(|v| v.as_str()) != Some("all") {
            c.insert("enabled".into(), serde_json::json!(false));
            c.insert("dryRun".into(), serde_json::json!(true));
        }
        c.remove("accountIds");
        let old: Policy =
            serde_json::from_value(record.value).map_err(|_| "v0.5.0 策略格式无效")?;
        return Ok((
            Some(old.config.validated()?),
            old.rules.validate_and_dedup()?,
        ));
    }
    if let Some(record) = state_get(host, "policy4", CURRENT_STATE_KEY)
        .await
        .map_err(failure)?
        .record
    {
        let old: Policy = serde_json::from_value(record.value).map_err(|_| "v0.4 策略格式无效")?;
        return Ok((
            Some(old.config.validated()?),
            old.rules.validate_and_dedup()?,
        ));
    }
    if let Some(record) = state_get(host, "policy", CURRENT_STATE_KEY)
        .await
        .map_err(failure)?
        .record
    {
        let mut old: Policy =
            serde_json::from_value(record.value).map_err(|_| "旧版策略格式无效")?;
        old.config.allow_exec = old.config.allow_sdk;
        old.config.allow_mcp = old.config.allow_cli;
        old.config.allow_app_server = old.config.allow_cli;
        old.config.observe_unknown = false;
        return Ok((
            Some(old.config.validated()?),
            old.rules.validate_and_dedup()?,
        ));
    }
    // 旧规则的版本号只在旧命名空间有效
    let (rules, _) = read_document::<DynamicRules>(host, RULES_NAMESPACE)
        .await
        .map_err(failure)?;
    Ok((None, rules.validate_and_dedup()?))
}

pub const AUDIT_NAMESPACE: &str = "audit";
pub const RULES_NAMESPACE: &str = "rules";
pub const CURRENT_STATE_KEY: &str = "current";
pub const MAX_RECENT_EVENTS: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    Blocked,
    DryRun,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditEvent {
    // Keep in-process diagnostics on the corresponding event. The durable audit
    // schema stays compatible, and older rows never inherit a later request's data.
    #[serde(skip)]
    pub details: Option<serde_json::Value>,
    pub timestamp_ms: u64,
    pub action: AuditAction,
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
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditSnapshot {
    pub total_checked: u64,
    pub total_allowed: u64,
    pub total_blocked: u64,
    pub total_dry_run: u64,
    pub recent: Vec<AuditEvent>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RulesLoadState {
    Uninitialized,
    Ready,
    Stale,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RulesSnapshot {
    pub config: Option<GuardConfig>,
    pub rules: DynamicRules,
    pub version: Option<u64>,
    pub load_state: RulesLoadState,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthMetrics {
    pub rules_load_state: RulesLoadState,
    pub filtered_schedules: u64,
    pub rules_last_error: Option<String>,
    pub account_lookup_ok: u64,
    pub account_lookup_fail: u64,
    pub unresolved_key_count: u64,
    pub unknown_account_count: u64,
    pub missing_context_count: u64,
    pub audit_write_failures: u64,
    pub audit_dropped_persists: u64,
    pub log_dropped_count: u64,
    pub last_audit_persist_ms: u64,
}

struct RulesMemory {
    config: Option<GuardConfig>,
    retry_after: u64,
    state: RulesLoadState,
    version: Option<u64>,
    rules: DynamicRules,
    last_error: Option<String>,
}

impl Default for RulesMemory {
    fn default() -> Self {
        Self {
            state: RulesLoadState::Uninitialized,
            config: None,
            retry_after: 0,
            version: None,
            rules: DynamicRules::default(),
            last_error: None,
        }
    }
}

impl RulesMemory {
    fn snapshot(&self) -> RulesSnapshot {
        RulesSnapshot {
            rules: self.rules.clone(),
            config: self.config.clone(),
            version: self.version,
            load_state: self.state,
            last_error: self.last_error.clone(),
        }
    }
    fn reusable(&self) -> bool {
        self.state == RulesLoadState::Ready || now_ms() < self.retry_after
    }
}

#[derive(Default)]
struct AuditBase {
    snapshot: AuditSnapshot,
    version: Option<u64>,
}

// Only increments since the last acknowledged write. Never hold this ring across IPC.
#[derive(Default)]
struct Flagged {
    blocked: u64,
    dry_run: u64,
    recent: VecDeque<AuditEvent>,
}

#[derive(Default)]
struct InnerStore {
    insights: crate::insights::Insights,
    allowed: AtomicU64,
    filtered_schedules: AtomicU64,
    flagged: StdMutex<Flagged>,
    audit_base: Mutex<Option<AuditBase>>,
    next_flush: AtomicU64,
    account_lookup_ok: AtomicU64,
    account_lookup_fail: AtomicU64,
    unresolved_key_count: AtomicU64,
    unknown_account_count: AtomicU64,
    missing_context_count: AtomicU64,
    audit_write_failures: AtomicU64,
    audit_dropped_persists: AtomicU64,
    log_dropped_count: AtomicU64,
    last_audit_persist_ms: AtomicU64,
    rules: RwLock<RulesMemory>,
    rules_load_lock: Mutex<()>,
}

#[derive(Clone, Default)]
pub struct GuardStore {
    inner: Arc<InnerStore>,
}

impl GuardStore {
    pub fn insights(&self) -> &crate::insights::Insights {
        &self.inner.insights
    }
    pub fn record_filtered(&self) {
        self.inner
            .filtered_schedules
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_account_lookup_ok(&self) {
        self.inner.account_lookup_ok.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_account_lookup_fail(&self) {
        self.inner
            .account_lookup_fail
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_unresolved_key(&self) {
        self.inner
            .unresolved_key_count
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn record_unknown_account(&self) {
        self.inner
            .unknown_account_count
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_missing_context(&self) {
        self.inner
            .missing_context_count
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_log_dropped(&self) {
        self.inner.log_dropped_count.fetch_add(1, Ordering::Relaxed);
    }

    pub async fn record_allowed(&self, host: &HostClient, category: &str) {
        self.insights().record(category, None, false);
        self.inner.allowed.fetch_add(1, Ordering::Relaxed);
        self.maybe_flush(host).await;
    }

    fn flagged(&self) -> std::sync::MutexGuard<'_, Flagged> {
        self.inner.flagged.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub async fn record_flagged(&self, host: &HostClient, event: AuditEvent) {
        {
            let mut pending = self.flagged();
            self.insights().record(
                &event.category,
                Some(event.action),
                crate::insights::review(&event),
            );
            match event.action {
                AuditAction::DryRun => pending.dry_run += 1,
                AuditAction::Blocked => pending.blocked += 1,
            }
            if pending.recent.len() == MAX_RECENT_EVENTS {
                pending.recent.pop_back();
            }
            pending.recent.push_front(event);
        }
        self.maybe_flush(host).await;
    }

    // HostClient expires with the parent call. Coalesce on traffic, never spawn detached RPCs.
    async fn maybe_flush(&self, host: &HostClient) {
        let now = now_ms();
        if now < self.inner.next_flush.load(Ordering::Relaxed) {
            return;
        }
        let Ok(mut base) = self.inner.audit_base.try_lock() else {
            self.inner
                .audit_dropped_persists
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        self.inner.next_flush.store(now + 5000, Ordering::Relaxed);
        if !matches!(
            tokio::time::timeout(
                Duration::from_millis(40),
                self.flush(host, &mut base, false)
            )
            .await,
            Ok(Ok(()))
        ) {
            self.inner
                .audit_write_failures
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    pub async fn get_rules(&self, host: &HostClient) -> RulesSnapshot {
        let current = self.inner.rules.read().await;
        if current.reusable() {
            return current.snapshot();
        }
        drop(current);
        self.load_rules(host, false).await
    }

    pub async fn reload_rules(&self, host: &HostClient) -> RulesSnapshot {
        self.load_rules(host, true).await
    }

    async fn load_rules(&self, host: &HostClient, force: bool) -> RulesSnapshot {
        let _load_guard = self.inner.rules_load_lock.lock().await;
        if !force {
            let current = self.inner.rules.read().await;
            if current.reusable() {
                return current.snapshot();
            }
        }
        let result = read_policy(host).await;
        let mut guard = self.inner.rules.write().await;
        match result {
            Ok((config, rules, version)) => {
                guard.config = config;
                guard.rules = rules;
                guard.version = version;
                guard.state = RulesLoadState::Ready;
                guard.last_error = None;
            }
            Err(message) => {
                guard.state = match guard.state {
                    RulesLoadState::Ready | RulesLoadState::Stale => RulesLoadState::Stale,
                    _ => RulesLoadState::Failed,
                };
                guard.retry_after = now_ms() + 2000;
                guard.last_error = Some(message);
            }
        }
        guard.snapshot()
    }

    // Validate inherited rules before removing the override. The old namespaces stay intact.
    pub async fn restore_policy(
        &self,
        host: &HostClient,
        expected_version: u64,
    ) -> Result<RulesSnapshot, SaveRulesError> {
        let _load_guard = self.inner.rules_load_lock.lock().await;
        let (config, rules) = inherited(host).await.map_err(SaveRulesError::Validation)?;
        let req = StateDeleteRequest {
            namespace: POLICY_NAMESPACE.into(),
            key: CURRENT_STATE_KEY.into(),
            expected_version,
        };
        let fault = || {
            SaveRulesError::Host(PluginFault::new(
                ErrorCode::Fault,
                "无法确认策略删除结果，请重新载入",
            ))
        };
        let reply = host
            .call(
                STATE_DELETE,
                serde_json::to_value(req).map_err(|_| fault())?,
                Vec::new(),
            )
            .await
            .map_err(|e| SaveRulesError::Host(e.into_plugin_fault()))?;
        let result: StateDeleteResult =
            serde_json::from_value(reply.result).map_err(|_| fault())?;
        if !result.deleted {
            return Err(fault());
        }
        let mut guard = self.inner.rules.write().await;
        guard.config = config;
        guard.rules = rules;
        guard.version = None;
        guard.state = RulesLoadState::Ready;
        guard.last_error = None;
        Ok(guard.snapshot())
    }

    /// True optimistic concurrency CAS: uses the caller-supplied `expected_version` directly.
    pub async fn save_policy(
        &self,
        host: &HostClient,
        expected_version: Option<u64>,
        config: GuardConfig,
        rules: DynamicRules,
    ) -> Result<RulesSnapshot, SaveRulesError> {
        let validated = rules
            .validate_and_dedup()
            .map_err(SaveRulesError::Validation)?;
        let config = config.validated().map_err(SaveRulesError::Validation)?;
        let value = serde_json::to_value(Policy {
            config: config.clone(),
            rules: validated.clone(),
        })
        .map_err(|_| SaveRulesError::Host(PluginFault::new(ErrorCode::Fault, "encode error")))?;

        let _load_guard = self.inner.rules_load_lock.lock().await;
        let put = state_put(
            host,
            POLICY_NAMESPACE,
            CURRENT_STATE_KEY,
            value,
            expected_version,
        )
        .await
        .map_err(SaveRulesError::Host)?;

        let mut guard = self.inner.rules.write().await;
        guard.config = Some(config);
        guard.rules = validated;
        guard.version = Some(put.version);
        guard.state = RulesLoadState::Ready;
        guard.last_error = None;
        Ok(guard.snapshot())
    }

    pub async fn snapshot_audit(&self, host: &HostClient) -> AuditSnapshot {
        let mut base = self.inner.audit_base.lock().await;
        if self.flush(host, &mut base, false).await.is_err() {
            self.inner
                .audit_write_failures
                .fetch_add(1, Ordering::Relaxed);
        }
        let mut snapshot = self.pending();
        if let Some(saved) = base.as_ref() {
            snapshot.append_history(&saved.snapshot);
        }
        snapshot
    }

    pub async fn clear_audit(&self, host: &HostClient) -> Result<AuditSnapshot, PluginFault> {
        let mut base = self.inner.audit_base.lock().await;
        self.insights()
            .reset(host, self.flush(host, &mut base, true))
            .await?;
        Ok(self.pending())
    }

    pub async fn health_metrics(&self) -> HealthMetrics {
        let rules_guard = self.inner.rules.read().await;
        HealthMetrics {
            rules_load_state: rules_guard.state,
            filtered_schedules: self.inner.filtered_schedules.load(Ordering::Relaxed),
            rules_last_error: rules_guard.last_error.clone(),
            account_lookup_ok: self.inner.account_lookup_ok.load(Ordering::Relaxed),
            account_lookup_fail: self.inner.account_lookup_fail.load(Ordering::Relaxed),
            unresolved_key_count: self.inner.unresolved_key_count.load(Ordering::Relaxed),
            unknown_account_count: self.inner.unknown_account_count.load(Ordering::Relaxed),
            missing_context_count: self.inner.missing_context_count.load(Ordering::Relaxed),
            audit_write_failures: self.inner.audit_write_failures.load(Ordering::Relaxed),
            audit_dropped_persists: self.inner.audit_dropped_persists.load(Ordering::Relaxed),
            log_dropped_count: self.inner.log_dropped_count.load(Ordering::Relaxed),
            last_audit_persist_ms: self.inner.last_audit_persist_ms.load(Ordering::Relaxed),
        }
    }

    fn pending(&self) -> AuditSnapshot {
        let allowed = self.inner.allowed.load(Ordering::Relaxed);
        let flagged = self.flagged();
        AuditSnapshot {
            total_checked: allowed + flagged.blocked + flagged.dry_run,
            total_allowed: allowed,
            total_blocked: flagged.blocked,
            total_dry_run: flagged.dry_run,
            recent: flagged.recent.iter().cloned().collect(),
        }
    }

    fn acknowledge(&self, delta: &AuditSnapshot) {
        self.inner
            .allowed
            .fetch_sub(delta.total_allowed, Ordering::Relaxed);
        let mut flagged = self.flagged();
        flagged.blocked -= delta.total_blocked;
        flagged.dry_run -= delta.total_dry_run;
        let remaining = (flagged.blocked + flagged.dry_run).min(MAX_RECENT_EVENTS as u64);
        flagged.recent.truncate(remaining as usize);
    }

    async fn flush(
        &self,
        host: &HostClient,
        base: &mut Option<AuditBase>,
        clear: bool,
    ) -> Result<(), PluginFault> {
        let delta = self.pending();
        for attempt in 0..=1 {
            if base.is_none() {
                let (snapshot, version) = read_document(host, AUDIT_NAMESPACE).await?;
                *base = Some(AuditBase { snapshot, version });
            }
            if !clear && delta.total_checked == 0 {
                return Ok(());
            }
            let saved = base.as_ref().expect("hydrated above");
            let mut snapshot = AuditSnapshot::default();
            if !clear {
                snapshot = delta.clone();
                snapshot.append_history(&saved.snapshot);
            }
            let value = serde_json::to_value(&snapshot)
                .map_err(|_| PluginFault::new(ErrorCode::Fault, "failed to encode audit"))?;
            match state_put(
                host,
                AUDIT_NAMESPACE,
                CURRENT_STATE_KEY,
                value,
                saved.version,
            )
            .await
            {
                Ok(put) => {
                    *base = Some(AuditBase {
                        snapshot,
                        version: Some(put.version),
                    });
                    self.acknowledge(&delta);
                    self.inner
                        .last_audit_persist_ms
                        .store(now_ms(), Ordering::Relaxed);
                    return Ok(());
                }
                Err(err) if err.code == ErrorCode::Conflict => {
                    *base = None;
                    if attempt == 1 || clear {
                        return Err(err);
                    }
                }
                Err(err) => return Err(err),
            }
        }
        unreachable!()
    }
}

impl AuditSnapshot {
    fn append_history(&mut self, saved: &Self) {
        self.total_checked = self.total_checked.saturating_add(saved.total_checked);
        self.total_allowed = self.total_allowed.saturating_add(saved.total_allowed);
        self.total_blocked = self.total_blocked.saturating_add(saved.total_blocked);
        self.total_dry_run = self.total_dry_run.saturating_add(saved.total_dry_run);
        self.recent.extend(
            saved
                .recent
                .iter()
                .take(MAX_RECENT_EVENTS.saturating_sub(self.recent.len()))
                .cloned(),
        );
    }
}

// v0.1.0 records use guard/{rules,audit}. Never carry their CAS version into a new namespace.
async fn read_document<T: serde::de::DeserializeOwned + Default>(
    host: &HostClient,
    namespace: &str,
) -> Result<(T, Option<u64>), PluginFault> {
    let invalid = || PluginFault::new(ErrorCode::Fault, "invalid stored document");
    let (value, version) =
        if let Some(record) = state_get(host, namespace, CURRENT_STATE_KEY).await?.record {
            (record.value, Some(record.version))
        } else if let Some(mut old) = state_get(host, "guard", namespace).await?.record {
            if old
                .value
                .as_object_mut()
                .and_then(|v| v.remove("kind"))
                .as_ref()
                .and_then(serde_json::Value::as_str)
                != Some(namespace)
            {
                return Err(invalid());
            }
            (old.value, None)
        } else {
            return Ok((T::default(), None));
        };
    Ok((
        serde_json::from_value(value).map_err(|_| invalid())?,
        version,
    ))
}

pub enum SaveRulesError {
    Validation(String),
    Host(PluginFault),
}

pub(crate) async fn state_get(
    host: &HostClient,
    namespace: &str,
    key: &str,
) -> Result<StateGetResult, PluginFault> {
    let req = StateGetRequest {
        namespace: namespace.to_owned(),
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

pub(crate) async fn state_put(
    host: &HostClient,
    namespace: &str,
    key: &str,
    value: serde_json::Value,
    expected_version: Option<u64>,
) -> Result<StatePutResult, PluginFault> {
    let req = StatePutRequest {
        namespace: namespace.to_owned(),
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
