use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use gateway_plugin_sdk::{
    ErrorCode, PluginFault,
    call::host::{
        STATE_GET, STATE_PUT, StateGetRequest, StateGetResult, StatePutRequest, StatePutResult,
    },
    client::{HostClient, SessionError},
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock};

use crate::config::DynamicRules;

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
    pub rules: DynamicRules,
    pub version: Option<u64>,
    pub load_state: RulesLoadState,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthMetrics {
    pub rules_load_state: RulesLoadState,
    pub rules_last_error: Option<String>,
    pub account_lookup_ok: u64,
    pub account_lookup_fail: u64,
    pub unknown_account_count: u64,
    pub missing_context_count: u64,
    pub audit_write_failures: u64,
    pub audit_dropped_persists: u64,
    pub log_dropped_count: u64,
    pub last_audit_persist_ms: u64,
}

struct RulesMemory {
    state: RulesLoadState,
    version: Option<u64>,
    rules: DynamicRules,
    last_error: Option<String>,
}

impl Default for RulesMemory {
    fn default() -> Self {
        Self {
            state: RulesLoadState::Uninitialized,
            version: None,
            rules: DynamicRules::default(),
            last_error: None,
        }
    }
}

struct InnerStore {
    total_checked: AtomicU64,
    total_allowed: AtomicU64,
    total_blocked: AtomicU64,
    total_dry_run: AtomicU64,
    account_lookup_ok: AtomicU64,
    account_lookup_fail: AtomicU64,
    unknown_account_count: AtomicU64,
    missing_context_count: AtomicU64,
    audit_write_failures: AtomicU64,
    audit_dropped_persists: AtomicU64,
    log_dropped_count: AtomicU64,
    last_audit_persist_ms: AtomicU64,
    audit_hydrated: AtomicBool,
    audit_dirty: AtomicBool,
    recent: StdMutex<VecDeque<AuditEvent>>,
    audit_version: Mutex<Option<u64>>,
    audit_persist_lock: Mutex<()>,
    rules: RwLock<RulesMemory>,
    rules_load_lock: Mutex<()>,
}

impl Default for InnerStore {
    fn default() -> Self {
        Self {
            total_checked: AtomicU64::new(0),
            total_allowed: AtomicU64::new(0),
            total_blocked: AtomicU64::new(0),
            total_dry_run: AtomicU64::new(0),
            account_lookup_ok: AtomicU64::new(0),
            account_lookup_fail: AtomicU64::new(0),
            unknown_account_count: AtomicU64::new(0),
            missing_context_count: AtomicU64::new(0),
            audit_write_failures: AtomicU64::new(0),
            audit_dropped_persists: AtomicU64::new(0),
            log_dropped_count: AtomicU64::new(0),
            last_audit_persist_ms: AtomicU64::new(0),
            audit_hydrated: AtomicBool::new(false),
            audit_dirty: AtomicBool::new(false),
            recent: StdMutex::new(VecDeque::with_capacity(MAX_RECENT_EVENTS)),
            audit_version: Mutex::new(None),
            audit_persist_lock: Mutex::new(()),
            rules: RwLock::new(RulesMemory::default()),
            rules_load_lock: Mutex::new(()),
        }
    }
}

/// Non-blocking hot-path store:
/// - Counters are lock-free atomics.
/// - Recent events ring buffer lock is never held across `.await` or host RPC.
/// - Rules persistence enforces strict caller-provided `expected_version` CAS.
#[derive(Clone, Default)]
pub struct GuardStore {
    inner: Arc<InnerStore>,
}

impl GuardStore {
    pub fn record_account_lookup_ok(&self) {
        self.inner.account_lookup_ok.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_account_lookup_fail(&self) {
        self.inner
            .account_lookup_fail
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

    /// Lock-free hot-path counter update for allowed requests (zero RPC, zero contention).
    pub fn record_allowed_fast(&self) {
        self.inner.total_checked.fetch_add(1, Ordering::Relaxed);
        self.inner.total_allowed.fetch_add(1, Ordering::Relaxed);
        self.inner.audit_dirty.store(true, Ordering::Release);
    }

    /// Records a blocked or dry-run event into memory without holding the ring lock across RPC,
    /// then performs a coalesced best-effort persistence using `try_lock` so bursts never stall.
    pub async fn record_flagged(&self, host: &HostClient, event: AuditEvent, is_dry_run: bool) {
        self.inner.total_checked.fetch_add(1, Ordering::Relaxed);
        if is_dry_run {
            self.inner.total_dry_run.fetch_add(1, Ordering::Relaxed);
        } else {
            self.inner.total_blocked.fetch_add(1, Ordering::Relaxed);
        }
        {
            let mut ring = self
                .inner
                .recent
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if ring.len() >= MAX_RECENT_EVENTS {
                ring.pop_back();
            }
            ring.push_front(event);
        }
        self.inner.audit_dirty.store(true, Ordering::Release);

        // Coalesce concurrent writes without blocking request threads.
        let Ok(_persist_guard) = self.inner.audit_persist_lock.try_lock() else {
            self.inner
                .audit_dropped_persists
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        if let Err(_err) = self.persist_audit_under_lock(host).await {
            self.inner
                .audit_write_failures
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    pub async fn get_rules(&self, host: &HostClient) -> RulesSnapshot {
        {
            let guard = self.inner.rules.read().await;
            if guard.state == RulesLoadState::Ready {
                return RulesSnapshot {
                    rules: guard.rules.clone(),
                    version: guard.version,
                    load_state: guard.state,
                    last_error: guard.last_error.clone(),
                };
            }
        }
        self.reload_rules(host).await
    }

    pub async fn reload_rules(&self, host: &HostClient) -> RulesSnapshot {
        let _load_guard = self.inner.rules_load_lock.lock().await;
        match state_get(host, RULES_NAMESPACE, CURRENT_STATE_KEY).await {
            Ok(result) => {
                let mut guard = self.inner.rules.write().await;
                match result.record {
                    None => {
                        guard.rules = DynamicRules::default();
                        guard.version = None;
                        guard.state = RulesLoadState::Ready;
                        guard.last_error = None;
                    }
                    Some(record) => match serde_json::from_value::<DynamicRules>(record.value)
                        .map_err(|err| format!("动态规则反序列化失败: {err}"))
                        .and_then(DynamicRules::validate_and_dedup)
                    {
                        Ok(rules) => {
                            guard.rules = rules;
                            guard.version = Some(record.version);
                            guard.state = RulesLoadState::Ready;
                            guard.last_error = None;
                        }
                        Err(msg) => {
                            guard.state = if guard.version.is_some() {
                                RulesLoadState::Stale
                            } else {
                                RulesLoadState::Failed
                            };
                            guard.last_error = Some(msg);
                        }
                    },
                }
                RulesSnapshot {
                    rules: guard.rules.clone(),
                    version: guard.version,
                    load_state: guard.state,
                    last_error: guard.last_error.clone(),
                }
            }
            Err(err) => {
                let mut guard = self.inner.rules.write().await;
                guard.state = if guard.version.is_some() {
                    RulesLoadState::Stale
                } else {
                    RulesLoadState::Failed
                };
                guard.last_error = Some(format!("宿主读取动态规则失败: {}", err.message));
                RulesSnapshot {
                    rules: guard.rules.clone(),
                    version: guard.version,
                    load_state: guard.state,
                    last_error: guard.last_error.clone(),
                }
            }
        }
    }

    /// True optimistic concurrency CAS: uses the caller-supplied `expected_version` directly.
    pub async fn save_rules(
        &self,
        host: &HostClient,
        expected_version: Option<u64>,
        rules: DynamicRules,
    ) -> Result<RulesSnapshot, SaveRulesError> {
        let validated = rules
            .validate_and_dedup()
            .map_err(SaveRulesError::Validation)?;
        let value = serde_json::to_value(&validated)
            .map_err(|_| SaveRulesError::Host(PluginFault::new(ErrorCode::Fault, "encode error")))?;

        let _load_guard = self.inner.rules_load_lock.lock().await;
        let put = state_put(host, RULES_NAMESPACE, CURRENT_STATE_KEY, value, expected_version)
            .await
            .map_err(SaveRulesError::Host)?;

        let mut guard = self.inner.rules.write().await;
        guard.rules = validated.clone();
        guard.version = Some(put.version);
        guard.state = RulesLoadState::Ready;
        guard.last_error = None;

        Ok(RulesSnapshot {
            rules: validated,
            version: Some(put.version),
            load_state: RulesLoadState::Ready,
            last_error: None,
        })
    }

    pub async fn snapshot_audit(&self, host: &HostClient) -> AuditSnapshot {
        let _persist_guard = self.inner.audit_persist_lock.lock().await;
        let _ = self.hydrate_audit_under_lock(host).await;
        if self.inner.audit_dirty.load(Ordering::Acquire) {
            if let Err(_err) = self.persist_audit_under_lock(host).await {
                self.inner
                    .audit_write_failures
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        self.read_memory_snapshot()
    }

    /// Persists the cleared state FIRST; only resets memory if persistence succeeds.
    pub async fn clear_audit(&self, host: &HostClient) -> Result<AuditSnapshot, PluginFault> {
        let _persist_guard = self.inner.audit_persist_lock.lock().await;
        let _ = self.hydrate_audit_under_lock(host).await;

        let empty = AuditSnapshot::default();
        let value = serde_json::to_value(&empty)
            .map_err(|_| PluginFault::new(ErrorCode::Fault, "failed to encode audit"))?;

        let mut version_guard = self.inner.audit_version.lock().await;
        let new_version = match state_put(
            host,
            AUDIT_NAMESPACE,
            CURRENT_STATE_KEY,
            value.clone(),
            *version_guard,
        )
        .await
        {
            Ok(put) => put.version,
            Err(err) if err.code == ErrorCode::Conflict => {
                let latest = state_get(host, AUDIT_NAMESPACE, CURRENT_STATE_KEY).await?;
                let expected = latest.record.map(|r| r.version);
                state_put(host, AUDIT_NAMESPACE, CURRENT_STATE_KEY, value, expected)
                    .await?
                    .version
            }
            Err(err) => return Err(err),
        };
        *version_guard = Some(new_version);

        self.inner.total_checked.store(0, Ordering::Relaxed);
        self.inner.total_allowed.store(0, Ordering::Relaxed);
        self.inner.total_blocked.store(0, Ordering::Relaxed);
        self.inner.total_dry_run.store(0, Ordering::Relaxed);
        {
            let mut ring = self
                .inner
                .recent
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            ring.clear();
        }
        self.inner.audit_hydrated.store(true, Ordering::Release);
        self.inner.audit_dirty.store(false, Ordering::Release);
        self.inner
            .last_audit_persist_ms
            .store(now_ms(), Ordering::Relaxed);
        Ok(empty)
    }

    pub async fn health_metrics(&self) -> HealthMetrics {
        let rules_guard = self.inner.rules.read().await;
        HealthMetrics {
            rules_load_state: rules_guard.state,
            rules_last_error: rules_guard.last_error.clone(),
            account_lookup_ok: self.inner.account_lookup_ok.load(Ordering::Relaxed),
            account_lookup_fail: self.inner.account_lookup_fail.load(Ordering::Relaxed),
            unknown_account_count: self.inner.unknown_account_count.load(Ordering::Relaxed),
            missing_context_count: self.inner.missing_context_count.load(Ordering::Relaxed),
            audit_write_failures: self.inner.audit_write_failures.load(Ordering::Relaxed),
            audit_dropped_persists: self.inner.audit_dropped_persists.load(Ordering::Relaxed),
            log_dropped_count: self.inner.log_dropped_count.load(Ordering::Relaxed),
            last_audit_persist_ms: self.inner.last_audit_persist_ms.load(Ordering::Relaxed),
        }
    }

    fn read_memory_snapshot(&self) -> AuditSnapshot {
        let recent = {
            let ring = self
                .inner
                .recent
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            ring.iter().cloned().collect()
        };
        AuditSnapshot {
            total_checked: self.inner.total_checked.load(Ordering::Relaxed),
            total_allowed: self.inner.total_allowed.load(Ordering::Relaxed),
            total_blocked: self.inner.total_blocked.load(Ordering::Relaxed),
            total_dry_run: self.inner.total_dry_run.load(Ordering::Relaxed),
            recent,
        }
    }

    async fn hydrate_audit_under_lock(&self, host: &HostClient) -> Result<(), PluginFault> {
        if self.inner.audit_hydrated.load(Ordering::Acquire) {
            return Ok(());
        }
        let result = state_get(host, AUDIT_NAMESPACE, CURRENT_STATE_KEY).await?;
        let mut version_guard = self.inner.audit_version.lock().await;
        if let Some(record) = result.record {
            *version_guard = Some(record.version);
            if let Ok(remote) = serde_json::from_value::<AuditSnapshot>(record.value) {
                self.merge_remote_audit(remote);
            }
        }
        self.inner.audit_hydrated.store(true, Ordering::Release);
        Ok(())
    }

    async fn persist_audit_under_lock(&self, host: &HostClient) -> Result<(), PluginFault> {
        // Hydrate before first write so historical audit records are never clobbered on restart.
        if !self.inner.audit_hydrated.load(Ordering::Acquire) {
            self.hydrate_audit_under_lock(host).await?;
        }
        let snapshot = self.read_memory_snapshot();
        let value = serde_json::to_value(&snapshot)
            .map_err(|_| PluginFault::new(ErrorCode::Fault, "failed to encode audit"))?;

        let mut version_guard = self.inner.audit_version.lock().await;
        match state_put(host, AUDIT_NAMESPACE, CURRENT_STATE_KEY, value, *version_guard).await {
            Ok(put) => {
                *version_guard = Some(put.version);
                self.inner.audit_dirty.store(false, Ordering::Release);
                self.inner
                    .last_audit_persist_ms
                    .store(now_ms(), Ordering::Relaxed);
                Ok(())
            }
            Err(err) if err.code == ErrorCode::Conflict => {
                let latest = state_get(host, AUDIT_NAMESPACE, CURRENT_STATE_KEY).await?;
                let expected = latest.record.as_ref().map(|r| r.version);
                if let Some(record) = latest.record
                    && let Ok(remote) = serde_json::from_value::<AuditSnapshot>(record.value)
                {
                    self.merge_remote_audit(remote);
                }
                let merged = self.read_memory_snapshot();
                let merged_value = serde_json::to_value(&merged)
                    .map_err(|_| PluginFault::new(ErrorCode::Fault, "failed to encode audit"))?;
                let put = state_put(
                    host,
                    AUDIT_NAMESPACE,
                    CURRENT_STATE_KEY,
                    merged_value,
                    expected,
                )
                .await?;
                *version_guard = Some(put.version);
                self.inner.audit_dirty.store(false, Ordering::Release);
                self.inner
                    .last_audit_persist_ms
                    .store(now_ms(), Ordering::Relaxed);
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    fn merge_remote_audit(&self, remote: AuditSnapshot) {
        self.inner
            .total_checked
            .fetch_max(remote.total_checked, Ordering::Relaxed);
        self.inner
            .total_allowed
            .fetch_max(remote.total_allowed, Ordering::Relaxed);
        self.inner
            .total_blocked
            .fetch_max(remote.total_blocked, Ordering::Relaxed);
        self.inner
            .total_dry_run
            .fetch_max(remote.total_dry_run, Ordering::Relaxed);

        let mut ring = self
            .inner
            .recent
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for ev in remote.recent {
            if ring.len() >= MAX_RECENT_EVENTS {
                break;
            }
            if !ring.iter().any(|existing| existing == &ev) {
                ring.push_back(ev);
            }
        }
    }
}

pub enum SaveRulesError {
    Validation(String),
    Host(PluginFault),
}

async fn state_get(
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

async fn state_put(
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
