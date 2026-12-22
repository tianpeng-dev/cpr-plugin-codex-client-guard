use std::collections::BTreeMap;

use gateway_plugin_sdk::{
    ErrorCode, PluginFault,
    call::{
        host::{LOG, LogLevel, LogRequest, LogResult},
        middleware::{MiddlewareMount, MiddlewareTransport},
    },
    client::{HostClient, MiddlewareResponse, RequestCall},
};
use serde_json::json;

use crate::{
    account_cache::{AccountClassification, AccountKindCache},
    config::{FallbackPolicy, GuardConfig, TARGET_PROVIDER_OPENAI, truncate_utf8},
    detector::{HeaderSignals, evaluate},
    state_store::{AuditAction, AuditEvent, GuardStore, now_ms},
};

pub async fn handle_attempt(
    config: &GuardConfig,
    store: &GuardStore,
    accounts: &AccountKindCache,
    call: RequestCall,
) -> Result<MiddlewareResponse, PluginFault> {
    // 1. Always bypass when disabled, outside attempt mount, or for read-only catalog/usage queries.
    if !config.enabled
        || call.request.head.mount != MiddlewareMount::Attempt
        || call.request.head.operation.eq_ignore_ascii_case("query")
    {
        return call.next.run(call.request).await;
    }

    // 2. Strictly protect OpenAI channel only; Antigravity / xAI / other providers always pass through.
    if !GuardConfig::is_protected_provider(call.request.head.provider.as_deref()) {
        return call.next.run(call.request).await;
    }

    // 3. When oauthOnly is enabled, classify the selected account via `host.auth.get_runtime`
    //    (binary payload RPC) so OpenAI API Key accounts are never mistakenly restricted.
    if config.oauth_only {
        let classification = accounts
            .classify(
                &call.host,
                TARGET_PROVIDER_OPENAI,
                call.request.head.account_id.as_deref(),
            )
            .await;

        match classification {
            AccountClassification::OpenAiOAuth => {
                store.record_account_lookup_ok();
            }
            AccountClassification::OpenAiApiKey | AccountClassification::Other => {
                store.record_account_lookup_ok();
                return call.next.run(call.request).await;
            }
            AccountClassification::Unknown => {
                store.record_account_lookup_fail();
                store.record_unknown_account();
                if config.log_rejections {
                    emit_host_log(
                        &call.host,
                        store,
                        "codex_client_guard.account_unknown",
                        &call,
                        "account_classification_unknown",
                        "",
                    )
                    .await;
                }
                match config.unknown_account_policy {
                    FallbackPolicy::AllowAndWarn => return call.next.run(call.request).await,
                    FallbackPolicy::Block => {
                        if config.dry_run {
                            return call.next.run(call.request).await;
                        }
                        return Err(PluginFault::new(
                            ErrorCode::Rejected,
                            "Codex client guard: account type unavailable",
                        ));
                    }
                }
            }
        }
    }

    // 4. Read client original headers from `call.context.request.headers` (captured at HTTP/WS entry).
    //    Note: `call.request.head.headers` is empty at `attempt` stage and MUST NOT be used here.
    let original_headers = match call.context.request.as_deref() {
        Some(req_ctx) => req_ctx.headers.as_slice(),
        None => {
            if call.request.head.transport == MiddlewareTransport::Internal {
                return call.next.run(call.request).await;
            }
            store.record_missing_context();
            if config.log_rejections {
                emit_host_log(
                    &call.host,
                    store,
                    "codex_client_guard.missing_context",
                    &call,
                    "missing_request_context",
                    "",
                )
                .await;
            }
            match config.missing_context_policy {
                FallbackPolicy::AllowAndWarn => return call.next.run(call.request).await,
                FallbackPolicy::Block => {
                    if config.dry_run {
                        return call.next.run(call.request).await;
                    }
                    return Err(PluginFault::new(
                        ErrorCode::Rejected,
                        "Codex client guard: missing original request headers",
                    ));
                }
            }
        }
    };

    let rules_snapshot = store.get_rules(&call.host).await;
    let signals = HeaderSignals::from_middleware_headers(original_headers);
    let result = evaluate(
        signals,
        &call.request.head.endpoint,
        config,
        &rules_snapshot.rules,
    );

    if result.allowed {
        store.record_allowed_fast();
        return call.next.run(call.request).await;
    }

    let action = if config.dry_run {
        AuditAction::DryRun
    } else {
        AuditAction::Blocked
    };
    let transport_label = transport_name(call.request.head.transport);

    let event = AuditEvent {
        timestamp_ms: now_ms(),
        action,
        reason: result.reason.to_owned(),
        category: result.category.as_str().to_owned(),
        client_key_id: truncate_utf8(&call.request.head.client_key_id, 128),
        provider: call
            .request
            .head
            .provider
            .as_deref()
            .map(|p| truncate_utf8(p, 64)),
        account_id: call
            .request
            .head
            .account_id
            .as_deref()
            .map(|a| truncate_utf8(a, 128)),
        model: call
            .request
            .head
            .model
            .as_deref()
            .map(|m| truncate_utf8(m, 128)),
        endpoint: truncate_utf8(&call.request.head.endpoint, 128),
        transport: transport_label.to_owned(),
        user_agent: result.sanitized_user_agent.clone(),
        originator: result.sanitized_originator,
    };

    store.record_flagged(&call.host, event, config.dry_run).await;

    if config.log_rejections {
        emit_host_log(
            &call.host,
            store,
            if config.dry_run {
                "codex_client_guard.dry_run"
            } else {
                "codex_client_guard.blocked"
            },
            &call,
            result.reason,
            &result.sanitized_user_agent,
        )
        .await;
    }

    if config.dry_run {
        return call.next.run(call.request).await;
    }

    // Native CPR attempt-stage policy denial:
    // ErrorCode::Rejected -> ProviderErrorKind::RequestPolicyDenied -> HTTP 403 / WS status 403.
    Err(PluginFault::new(
        ErrorCode::Rejected,
        format!("Codex client required ({})", result.reason),
    ))
}

fn transport_name(transport: MiddlewareTransport) -> &'static str {
    match transport {
        MiddlewareTransport::HttpJson => "http_json",
        MiddlewareTransport::HttpSse => "http_sse",
        MiddlewareTransport::WebSocket => "websocket",
        MiddlewareTransport::Internal => "internal",
    }
}

async fn emit_host_log(
    host: &HostClient,
    store: &GuardStore,
    event_name: &str,
    call: &RequestCall,
    reason: &str,
    sanitized_ua: &str,
) {
    let mut fields = BTreeMap::new();
    fields.insert("reason".to_owned(), json!(reason));
    fields.insert(
        "clientKeyId".to_owned(),
        json!(call.request.head.client_key_id),
    );
    fields.insert("endpoint".to_owned(), json!(call.request.head.endpoint));
    fields.insert(
        "transport".to_owned(),
        json!(transport_name(call.request.head.transport)),
    );
    if let Some(provider) = &call.request.head.provider {
        fields.insert("provider".to_owned(), json!(provider));
    }
    if let Some(account_id) = &call.request.head.account_id {
        fields.insert("accountId".to_owned(), json!(account_id));
    }
    if let Some(model) = &call.request.head.model {
        fields.insert("model".to_owned(), json!(model));
    }
    if !sanitized_ua.is_empty() {
        fields.insert("userAgent".to_owned(), json!(sanitized_ua));
    }

    let req = LogRequest {
        event: event_name.to_owned(),
        level: LogLevel::Warn,
        fields,
    };
    if let Ok(params) = serde_json::to_value(&req) {
        match host.call(LOG, params, Vec::new()).await {
            Ok(reply) => {
                if let Ok(res) = serde_json::from_value::<LogResult>(reply.result)
                    && !res.recorded
                {
                    store.record_log_dropped();
                }
            }
            Err(_) => {
                store.record_log_dropped();
            }
        }
    }
}
