use std::collections::BTreeMap;

use gateway_plugin_sdk::{
    PluginFault,
    call::{
        host::{LOG, LogLevel, LogRequest},
        middleware::MiddlewareTransport,
    },
    client::{HostClient, MiddlewareResponse, RequestCall},
};
use serde_json::json;

use crate::{
    account_cache::AccountKindCache,
    config::{GuardConfig, truncate_utf8},
    detector::{HeaderSignals, evaluate},
    response::build_rejection_response,
    state_store::{AuditEvent, GuardStore, now_ms},
};

pub async fn handle_attempt(
    config: &GuardConfig,
    store: &GuardStore,
    accounts: &AccountKindCache,
    call: RequestCall,
) -> Result<MiddlewareResponse, PluginFault> {
    if !config.enabled {
        return call.next.run(call.request).await;
    }

    // Read-only catalog queries (e.g. /v1/models) can bypass client restriction.
    if config.allow_catalog_queries && call.request.head.operation.eq_ignore_ascii_case("query") {
        return call.next.run(call.request).await;
    }

    // Only guard configured target providers (default: ["openai"]).
    let provider = call.request.head.provider.as_deref();
    if !config.matches_provider(provider) {
        return call.next.run(call.request).await;
    }

    // Optional oauthOnly: skip non-OAuth accounts (e.g. plain OpenAI API Key upstreams).
    if config.oauth_only
        && let (Some(provider_id), Some(account_id)) =
            (provider, call.request.head.account_id.as_deref())
        && let Some(false) = accounts.is_oauth(&call.host, provider_id, account_id).await
    {
        return call.next.run(call.request).await;
    }

    let dynamic_rules = store.get_rules(&call.host).await;
    let signals = HeaderSignals::from_middleware_headers(&call.request.head.headers);
    let result = evaluate(signals, &call.request.head.endpoint, config, &dynamic_rules);

    if result.allowed {
        store.record_allowed(&call.host).await;
        return call.next.run(call.request).await;
    }

    let action = if config.dry_run { "dry_run" } else { "blocked" };
    let transport_label = transport_name(call.request.head.transport);

    let event = AuditEvent {
        timestamp_ms: now_ms(),
        action: action.to_owned(),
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

    Ok(build_rejection_response(
        &call.request.head.protocol,
        config.reject_status,
        &config.reject_message,
        result.reason,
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
    if let Some(model) = &call.request.head.model {
        fields.insert("model".to_owned(), json!(model));
    }
    fields.insert("userAgent".to_owned(), json!(sanitized_ua));

    let req = LogRequest {
        event: event_name.to_owned(),
        level: LogLevel::Warn,
        fields,
    };
    if let Ok(params) = serde_json::to_value(&req) {
        let _ = host.call(LOG, params, Vec::new()).await;
    }
}
