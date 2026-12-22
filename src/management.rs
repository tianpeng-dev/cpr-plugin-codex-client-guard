use gateway_plugin_sdk::{
    ErrorCode, PluginFault,
    call::management::{
        ManagementPage, ManagementRegistration, ManagementRequest, ManagementResource,
        ManagementResponse, ManagementRoute,
    },
    client::{TypedCall, TypedReply},
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    config::{DynamicRules, GuardConfig},
    detector::{HeaderSignals, evaluate},
    state_store::GuardStore,
};

const JSON_CONTENT_TYPE: &str = "application/json";
const MAX_BODY_BYTES: usize = 128 * 1024;

#[must_use]
pub fn registration() -> ManagementRegistration {
    let get = |path: &str| ManagementRoute {
        method: "GET".to_owned(),
        path: path.to_owned(),
        request_content_types: Vec::new(),
        response_content_types: vec![JSON_CONTENT_TYPE.to_owned()],
    };
    let post = |path: &str| ManagementRoute {
        method: "POST".to_owned(),
        path: path.to_owned(),
        request_content_types: vec![JSON_CONTENT_TYPE.to_owned()],
        response_content_types: vec![JSON_CONTENT_TYPE.to_owned()],
    };

    ManagementRegistration {
        routes: vec![
            get("api/overview"),
            post("api/rules"),
            post("api/audit/clear"),
            post("api/simulate"),
        ],
        resources: ["web/index.html", "web/app.js", "web/app.css"]
            .into_iter()
            .map(|path| ManagementResource {
                path: path.to_owned(),
                public: false,
            })
            .collect(),
        pages: vec![ManagementPage {
            id: "codex-client-guard".to_owned(),
            title: "Codex 客户端护盾".to_owned(),
            description: Some(
                "限制 Codex 渠道仅允许官方客户端，查看拦截审计、动态白黑名单与规则模拟".to_owned(),
            ),
            entry: "web/index.html".to_owned(),
            icon: None,
        }],
        callbacks: Vec::new(),
    }
}

#[derive(Serialize)]
struct ApiError {
    #[serde(skip)]
    status: u16,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    fn invalid(message: impl Into<String>) -> Self {
        Self::new(400, "invalid_request", message)
    }

    fn into_reply(self) -> Result<TypedReply<ManagementResponse>, PluginFault> {
        encode(self.status, &json!({ "error": self }))
    }
}

impl From<PluginFault> for ApiError {
    fn from(error: PluginFault) -> Self {
        if error.code == ErrorCode::Conflict {
            Self::new(409, "conflict", "规则已被其他会话更新，请刷新后重试")
        } else {
            Self::new(502, "host_callback", "宿主状态读写未完成")
        }
    }
}

type ApiResult = Result<TypedReply<ManagementResponse>, ApiError>;

pub async fn handle(
    config: &GuardConfig,
    store: &GuardStore,
    call: TypedCall<ManagementRequest>,
) -> Result<TypedReply<ManagementResponse>, PluginFault> {
    route(config, store, call)
        .await
        .or_else(ApiError::into_reply)
}

async fn route(
    config: &GuardConfig,
    store: &GuardStore,
    call: TypedCall<ManagementRequest>,
) -> ApiResult {
    if !call.request.query.is_empty() {
        return Err(ApiError::invalid("此接口不支持查询参数"));
    }
    if call.payload.len() > MAX_BODY_BYTES {
        return Err(ApiError::invalid("请求体过大"));
    }

    match (call.request.method.as_str(), call.request.path.as_str()) {
        ("GET", "api/overview") => overview(config, store, &call).await,
        ("POST", "api/rules") => update_rules(store, &call).await,
        ("POST", "api/audit/clear") => clear_audit(store, &call).await,
        ("POST", "api/simulate") => simulate(config, store, &call).await,
        _ => Err(ApiError::new(404, "not_found", "未找到管理接口")),
    }
}

async fn overview(
    config: &GuardConfig,
    store: &GuardStore,
    call: &TypedCall<ManagementRequest>,
) -> ApiResult {
    let rules = store.get_rules(&call.host).await;
    let audit = store.snapshot_audit(&call.host).await;
    json_reply(&json!({
        "config": config,
        "rules": rules,
        "audit": audit,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RulesPayload {
    #[serde(default)]
    extra_allowed_ua_prefixes: Vec<String>,
    #[serde(default)]
    extra_blocked_ua_prefixes: Vec<String>,
}

async fn update_rules(store: &GuardStore, call: &TypedCall<ManagementRequest>) -> ApiResult {
    let payload: RulesPayload = serde_json::from_slice(&call.payload)
        .map_err(|_| ApiError::invalid("规则 JSON 格式无效"))?;
    let saved = store
        .save_rules(
            &call.host,
            DynamicRules {
                extra_allowed_ua_prefixes: payload.extra_allowed_ua_prefixes,
                extra_blocked_ua_prefixes: payload.extra_blocked_ua_prefixes,
            },
        )
        .await?;
    json_reply(&json!({ "rules": saved }))
}

async fn clear_audit(store: &GuardStore, call: &TypedCall<ManagementRequest>) -> ApiResult {
    let audit = store.clear_audit(&call.host).await?;
    json_reply(&json!({ "audit": audit }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SimulatePayload {
    #[serde(default)]
    user_agent: String,
    #[serde(default)]
    originator: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    x_client_name: String,
    #[serde(default = "default_endpoint")]
    endpoint: String,
}

fn default_endpoint() -> String {
    "/v1/responses".to_owned()
}

async fn simulate(
    config: &GuardConfig,
    store: &GuardStore,
    call: &TypedCall<ManagementRequest>,
) -> ApiResult {
    let payload: SimulatePayload = serde_json::from_slice(&call.payload)
        .map_err(|_| ApiError::invalid("模拟请求 JSON 格式无效"))?;
    let rules = store.get_rules(&call.host).await;

    let signals = HeaderSignals {
        user_agent: (!payload.user_agent.trim().is_empty()).then_some(payload.user_agent.as_str()),
        originator: (!payload.originator.trim().is_empty()).then_some(payload.originator.as_str()),
        version: (!payload.version.trim().is_empty()).then_some(payload.version.as_str()),
        x_client_name: (!payload.x_client_name.trim().is_empty())
            .then_some(payload.x_client_name.as_str()),
    };

    let result = evaluate(signals, &payload.endpoint, config, &rules);
    let effective_action = if !config.enabled {
        "bypassed_disabled"
    } else if result.allowed {
        "allowed"
    } else if config.dry_run {
        "dry_run"
    } else {
        "blocked"
    };

    json_reply(&json!({
        "effectiveAction": effective_action,
        "result": result,
    }))
}

fn json_reply(body: &impl Serialize) -> ApiResult {
    encode(200, body).map_err(|_| ApiError::new(500, "encoding", "管理接口响应编码失败"))
}

fn encode(
    status: u16,
    body: &impl Serialize,
) -> Result<TypedReply<ManagementResponse>, PluginFault> {
    let payload = serde_json::to_vec(body)
        .map_err(|_| PluginFault::new(ErrorCode::Fault, "管理接口响应编码失败"))?;
    Ok(TypedReply::new(ManagementResponse {
        headers: Vec::new(),
        status,
        content_type: JSON_CONTENT_TYPE.to_owned(),
    })
    .with_payload(payload))
}
