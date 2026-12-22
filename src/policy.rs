//! 调度前只排除确认受保护的候选，完成后按最终账号观察
use crate::{
    account_cache::{AccountClassification, AccountClassifier},
    config::{FallbackPolicy, GuardConfig, TARGET_PROVIDER_OPENAI, truncate_utf8},
    detector::{HeaderSignals, InspectionResult, evaluate},
    state_store::{AuditAction, AuditEvent, GuardStore, RulesLoadState, RulesSnapshot, now_ms},
};
use gateway_plugin_sdk::{
    PluginFault, RequestContext,
    call::{
        host::{LOG, LogLevel, LogRequest, LogResult},
        observation::Event,
        policy::{AccountScheduleDecision as Decision, AccountScheduleRequest},
    },
    client::{Empty, HostClient, TypedCall, TypedReply},
};
use serde_json::json;

pub struct Guard {
    pub initial: GuardConfig,
    pub store: GuardStore,
}

fn endpoint(ctx: &RequestContext) -> &str {
    ctx.uri.split('?').next().unwrap_or_default()
}
pub(crate) fn catalog(path: &str) -> bool {
    matches!(path, "/v1/models" | "/v1/usage") || path.starts_with("/v1/models/")
}
// SDK v7 omits the client ID from AccountScheduleRequest. Only for a would-be
// denial, resolve it via CPR's local verification RPC.
// Never store the credential or trust caller-supplied identity labels.
async fn caller_id(host: &HostClient, ctx: &RequestContext) -> Option<String> {
    let mut auth = ctx
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("authorization"));
    let raw = std::str::from_utf8(&auth.next()?.value).ok()?;
    if auth.next().is_some() || raw.trim().is_empty() {
        return None;
    }
    let verified = host
        .verify_client(gateway_plugin_sdk::call::data::VerifyClientRequest {
            authorization: raw.to_owned(),
        })
        .await
        .ok()?;
    crate::config::key_id(&verified.client_key_id).then_some(verified.client_key_id)
}

fn evidence(
    ctx: &RequestContext,
    cfg: &GuardConfig,
    result: &InspectionResult,
    version: Option<u64>,
    request_id: &str,
) -> serde_json::Value {
    let signals = HeaderSignals::from_middleware_headers(&ctx.headers);
    let fp = crate::detector::fingerprint_check(signals, cfg, result.category.as_str());
    json!({
        "requestId":truncate_utf8(request_id,128),
        "policyVersion":version,
        "method":truncate_utf8(&ctx.method,16),
        "fingerprint":fp,
        "signals":fp.map(|_|signals.fingerprint),
        "core":signals.user_agent.and_then(crate::detector::engine_version).map(|v|v.to_string()),
        "observeOnly": result.reason=="unrecognized_client" && cfg.observe_unknown,
        "dryRun":cfg.dry_run,
    })
}
impl Guard {
    async fn protected(&self, host: &HostClient, id: &str) -> bool {
        let kind = AccountClassifier
            .classify(host, TARGET_PROVIDER_OPENAI, Some(id))
            .await;
        if kind == AccountClassification::Unknown {
            self.store.record_account_lookup_fail();
            self.store.record_unknown_account();
        } else {
            self.store.record_account_lookup_ok();
        }
        kind == AccountClassification::OpenAiOAuth
    }

    fn inspect(&self, ctx: &RequestContext, policy: &RulesSnapshot) -> Option<InspectionResult> {
        let cfg = policy.config.as_ref().unwrap_or(&self.initial);
        if !cfg.enabled || policy.load_state != RulesLoadState::Ready || catalog(endpoint(ctx)) {
            return None;
        }
        if ctx.headers.is_empty() {
            self.store.record_missing_context();
            if cfg.missing_context_policy == FallbackPolicy::AllowAndWarn {
                return None;
            }
        }
        let mut result = evaluate(
            HeaderSignals::from_middleware_headers(&ctx.headers),
            endpoint(ctx),
            cfg,
            &policy.rules,
        );
        if ctx.headers.is_empty() {
            result.reason = "missing_request_context";
            result.allowed = false;
        }
        Some(result)
    }

    pub async fn schedule(
        &self,
        call: TypedCall<AccountScheduleRequest>,
    ) -> Result<TypedReply<Decision>, PluginFault> {
        let req = &call.request;
        let delegate = || Ok(TypedReply::new(Decision::Delegate));
        if !GuardConfig::is_protected_provider(Some(&req.provider)) || req.candidates.is_empty() {
            return delegate();
        }
        // 无入口的宿主内部任务没有可验证的客户端
        let Some(ctx) = call.context.request.as_deref() else {
            return delegate();
        };
        let policy = self.store.get_rules(&call.host).await;
        let cfg = policy.config.as_ref().unwrap_or(&self.initial);
        // 观察模式不查候选、不选号、不截断宿主的重试或亲和关系
        if cfg.dry_run {
            return delegate();
        }
        let Some(result) = self.inspect(ctx, &policy) else {
            return delegate();
        };
        if result.allowed || (result.reason == "unrecognized_client" && cfg.observe_unknown) {
            return delegate();
        }
        let mut client_key_id = String::new();
        if cfg.key_scope != crate::config::KeyScope::All {
            let Some(id) = caller_id(&call.host, ctx).await else {
                self.store.record_unresolved_key();
                return delegate();
            };
            if !cfg.in_scope(&id) {
                return delegate();
            }
            client_key_id = id;
        }
        let mut excluded = Vec::new();
        for candidate in &req.candidates {
            if self.protected(&call.host, &candidate.account_id).await {
                excluded.push(candidate.account_id.clone());
            }
        }
        if excluded.is_empty() {
            return delegate();
        }
        if excluded.len() != req.candidates.len() {
            self.store.record_filtered();
            return Ok(TypedReply::new(Decision::DelegateFiltered {
                exclude_account_ids: excluded,
            }));
        }
        // With all keys in scope resolve attribution only for a final denial.
        // A lookup failure must never turn a denial into an allow decision.
        if cfg.key_scope == crate::config::KeyScope::All {
            if let Ok(Some(id)) = tokio::time::timeout(
                std::time::Duration::from_millis(25),
                caller_id(&call.host, ctx),
            )
            .await
            {
                client_key_id = id
            } else {
                self.store.record_unresolved_key()
            }
        }
        let mut details = evidence(ctx, cfg, &result, policy.version, &req.request_id);
        details["attemptIndex"] = json!(req.attempt_index);
        self.flag(
            &call.host,
            cfg,
            &result,
            AuditEvent {
                details: Some(details),
                timestamp_ms: now_ms(),
                action: AuditAction::Blocked,
                category: result.category.as_str().into(),
                reason: result.reason.into(),
                client_key_id,
                provider: Some(req.provider.clone()),
                account_id: None,
                model: req.model.as_ref().map(|s| truncate_utf8(s, 128)),
                endpoint: truncate_utf8(endpoint(ctx), 128),
                transport: "scheduling".into(),
                user_agent: result.sanitized_user_agent.clone(),
                originator: result.sanitized_originator.clone(),
            },
        )
        .await;
        Ok(TypedReply::new(Decision::Reject))
    }

    pub async fn observe(&self, call: TypedCall<Event>) -> Result<TypedReply<Empty>, PluginFault> {
        let done = || Ok(TypedReply::new(Empty {}));
        let Event::RequestCompleted(event) = &call.request else {
            return done();
        };
        if event.operation.eq_ignore_ascii_case("query")
            || !GuardConfig::is_protected_provider(event.provider.as_deref())
        {
            return done();
        }
        let (Some(ctx), Some(id)) = (call.context.request.as_deref(), event.account_id.as_deref())
        else {
            return done();
        };
        let policy = self.store.get_rules(&call.host).await;
        let cfg = policy.config.as_ref().unwrap_or(&self.initial);
        if cfg.enabled && cfg.key_scope != crate::config::KeyScope::All && !catalog(endpoint(ctx)) {
            let key = event.client_key_id.as_deref().unwrap_or_default();
            if !crate::config::key_id(key) {
                self.store.record_unresolved_key();
                return done();
            }
            if !cfg.in_scope(key) {
                return done();
            }
        }
        let Some(result) = self.inspect(ctx, &policy) else {
            return done();
        };
        if !self.protected(&call.host, id).await {
            return done();
        }
        if cfg.fingerprint_mode != crate::config::FingerprintMode::Off {
            let signals = HeaderSignals::from_middleware_headers(&ctx.headers);
            let category = result.category.as_str();
            if let Some(matched) = crate::detector::fingerprint_check(signals, cfg, category) {
                self.store.insights().fingerprint(
                    signals.fingerprint,
                    matched,
                    category,
                    result.allowed && !matched,
                );
            }
        }
        if result.allowed {
            self.store
                .record_allowed(&call.host, result.category.as_str())
                .await;
        } else {
            // 终态观察不能拒绝已完成的请求，跨策略变更的命中也只记为观察
            let mut details = evidence(ctx, cfg, &result, policy.version, &event.request_id);
            details["outcome"] = json!(event.terminal.outcome);
            details["status"] = json!(event.terminal.client_status_code);
            details["attemptCount"] = json!(event.terminal.attempt_count);
            self.flag(
                &call.host,
                cfg,
                &result,
                AuditEvent {
                    details: Some(details),
                    timestamp_ms: now_ms(),
                    action: AuditAction::DryRun,
                    category: result.category.as_str().into(),
                    reason: result.reason.into(),
                    client_key_id: truncate_utf8(
                        event.client_key_id.as_deref().unwrap_or_default(),
                        128,
                    ),
                    provider: event.provider.clone(),
                    account_id: Some(truncate_utf8(id, 128)),
                    model: event
                        .requested_model
                        .as_ref()
                        .or(event.upstream_model.as_ref())
                        .map(|s| truncate_utf8(s, 128)),
                    endpoint: truncate_utf8(endpoint(ctx), 128),
                    transport: "observation".into(),
                    user_agent: result.sanitized_user_agent.clone(),
                    originator: result.sanitized_originator.clone(),
                },
            )
            .await;
        }
        self.store.insights().checkpoint(&call.host).await;
        done()
    }

    async fn flag(
        &self,
        host: &HostClient,
        cfg: &GuardConfig,
        result: &InspectionResult,
        event: AuditEvent,
    ) {
        let action = event.action;
        self.store.record_flagged(host, event).await;
        if !cfg.log_rejections {
            return;
        }
        let msg = LogRequest {
            event: match action {
                AuditAction::DryRun => "codex_client_guard.dry_run",
                AuditAction::Blocked => "codex_client_guard.blocked",
            }
            .into(),
            level: LogLevel::Warn,
            fields: [
                ("reason".to_owned(), json!(result.reason)),
                ("category".to_owned(), json!(result.category)),
            ]
            .into(),
        };
        if let Ok(params) = serde_json::to_value(msg) {
            let logged = tokio::time::timeout(
                std::time::Duration::from_millis(20),
                host.call(LOG, params, Vec::new()),
            )
            .await;
            let recorded = logged
                .ok()
                .and_then(Result::ok)
                .and_then(|reply| serde_json::from_value::<LogResult>(reply.result).ok())
                .is_some_and(|result| result.recorded);
            if !recorded {
                self.store.record_log_dropped();
            }
        }
    }
}
