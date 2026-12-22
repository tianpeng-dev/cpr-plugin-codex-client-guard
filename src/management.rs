//! 注册隔离管理页与策略、审计和模拟接口
use gateway_plugin_sdk::{
    ErrorCode, PluginFault,
    call::{
        management::{
            ManagementPage, ManagementRegistration, ManagementRequest, ManagementResource,
            ManagementResponse, ManagementRoute,
        },
        middleware::MiddlewareHeader,
    },
    client::{TypedCall, TypedReply},
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    config::{DynamicRules, GuardConfig},
    detector::{HeaderSignals, evaluate},
    state_store::{GuardStore, SaveRulesError},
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
            post("api/policy"),
            post("api/policy/restore"),
            post("api/rules"),
            post("api/rules/reload"),
            post("api/audit/clear"),
            post("api/insights/downgrade"),
            post("api/accounts"),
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
            description: Some("管理 OpenAI OAuth 账号的客户端访问策略".to_owned()),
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
            Self::new(
                409,
                "conflict",
                "策略已在其他页面更新，请重新载入并合并改动",
            )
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
        ("POST", "api/policy") => update_policy(store, &call).await,
        ("POST", "api/policy/restore") => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase", deny_unknown_fields)]
            struct RestorePayload {
                expected_version: u64,
            }
            let payload: RestorePayload = serde_json::from_slice(&call.payload)
                .map_err(|_| ApiError::invalid("请提交当前策略版本号"))?;
            let saved = store
                .restore_policy(&call.host, payload.expected_version)
                .await
                .map_err(save_error)?;
            json_reply(
                &json!({"config":saved.config.as_ref().unwrap_or(config),"rules":saved.rules,"rulesVersion":saved.version}),
            )
        }
        ("POST", "api/rules") => update_rules(config, store, &call).await,
        ("POST", "api/rules/reload") => reload_rules(store, &call).await,
        ("POST", "api/insights/downgrade") => {
            if serde_json::from_slice::<serde_json::Value>(&call.payload).ok()
                != Some(json!({"confirm":true}))
            {
                return Err(ApiError::invalid("请确认移除分类统计"));
            }
            if store.get_rules(&call.host).await.version.is_some() {
                return Err(ApiError::invalid(
                    "请先在高级设置中恢复继承策略，再准备回退",
                ));
            }
            store.insights().prepare_downgrade(&call.host).await?;
            json_reply(&json!({"paused":true}))
        }
        ("POST", "api/audit/clear") => clear_audit(store, &call).await,
        ("POST", "api/accounts") => accounts(&call).await,
        ("POST", "api/simulate") => simulate(config, store, &call).await,
        _ => Err(ApiError::new(404, "not_found", "未找到管理接口")),
    }
}

async fn accounts(call: &TypedCall<ManagementRequest>) -> ApiResult {
    use crate::account_cache::{AccountClassification, classify_runtime_account};
    use gateway_plugin_sdk::call::host::{AUTH_LIST, AuthListRequest, AuthListResult};
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Page {
        cursor: Option<String>,
    }
    let page: Page =
        serde_json::from_slice(&call.payload).map_err(|_| ApiError::invalid("分页无效"))?;
    if page.cursor.as_ref().is_some_and(|c| c.len() > 1024) {
        return Err(ApiError::invalid("分页无效"));
    }
    let query = AuthListRequest {
        provider_id: Some("openai".into()),
        cursor: page.cursor,
        limit: 50,
    };
    let unavailable = || ApiError::new(502, "account_list", "无法加载账号，请手动输入 ID");
    let reply = call
        .host
        .call(
            AUTH_LIST,
            json!({}),
            serde_json::to_vec(&query).map_err(|_| unavailable())?,
        )
        .await
        .map_err(|_| unavailable())?;
    if reply.result != json!({}) {
        return Err(unavailable());
    }
    let list: AuthListResult = serde_json::from_slice(&reply.payload).map_err(|_| unavailable())?;
    let accounts: Vec<_> = list
        .accounts
        .iter()
        .filter(|a| classify_runtime_account(a) == AccountClassification::OpenAiOAuth)
        .map(|a| json!({"id":a.account_id,"name":a.name,"enabled":a.enabled}))
        .collect();
    json_reply(&json!({"accounts":accounts,"nextCursor":list.next_cursor}))
}

async fn overview(
    config: &GuardConfig,
    store: &GuardStore,
    call: &TypedCall<ManagementRequest>,
) -> ApiResult {
    let rules = store.get_rules(&call.host).await;
    let initial = crate::state_store::inherited(&call.host)
        .await
        .map_err(ApiError::invalid)?
        .0;
    let audit = store.snapshot_audit(&call.host).await;
    let health = store.health_metrics().await;
    json_reply(&json!({
        "config": rules.config.as_ref().unwrap_or(config), "initialConfig":initial.as_ref().unwrap_or(config),"legacy":initial.is_some(),
        "rules": rules.rules,
        "rulesVersion": rules.version,
        "rulesLoadState": rules.load_state,
        "rulesLastError": rules.last_error,
        "audit": audit,"insights":store.insights().snapshot(&call.host).await,"reviewFlags":audit.recent.iter().map(crate::insights::review).collect::<Vec<_>>(),
        "health": health,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RulesPayload {
    #[serde(deserialize_with = "Option::deserialize")]
    expected_version: Option<u64>,
    extra_allowed_ua_prefixes: Vec<String>,
    extra_blocked_ua_prefixes: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PolicyPayload {
    #[serde(deserialize_with = "Option::deserialize")]
    expected_version: Option<u64>,
    config: serde_json::Value,
    rules: DynamicRules,
}

async fn update_policy(store: &GuardStore, call: &TypedCall<ManagementRequest>) -> ApiResult {
    let payload: PolicyPayload = serde_json::from_slice(&call.payload)
        .map_err(|_| ApiError::invalid("请提交完整策略与版本号"))?;
    let config = GuardConfig::from_value(&payload.config).map_err(ApiError::invalid)?;
    let keys = serde_json::to_value(&config).map_err(|_| ApiError::invalid("配置无效"))?;
    if keys
        .as_object()
        .is_none_or(|map| map.keys().any(|k| payload.config.get(k).is_none()))
    {
        return Err(ApiError::invalid("请提交完整策略"));
    }
    let saved = store
        .save_policy(&call.host, payload.expected_version, config, payload.rules)
        .await
        .map_err(save_error)?;
    json_reply(&json!({"config":saved.config,"rules":saved.rules,"rulesVersion":saved.version}))
}
fn save_error(err: SaveRulesError) -> ApiError {
    match err {
        SaveRulesError::Validation(msg) => ApiError::invalid(msg),
        SaveRulesError::Host(fault) => ApiError::from(fault),
    }
}
async fn update_rules(
    config: &GuardConfig,
    store: &GuardStore,
    call: &TypedCall<ManagementRequest>,
) -> ApiResult {
    let payload: RulesPayload = serde_json::from_slice(&call.payload)
        .map_err(|err| ApiError::invalid(format!("规则提交格式无效，须包含完整字段: {err}")))?;

    let saved = store
        .save_policy(
            &call.host,
            payload.expected_version,
            store
                .get_rules(&call.host)
                .await
                .config
                .unwrap_or_else(|| config.clone()),
            DynamicRules {
                extra_allowed_ua_prefixes: payload.extra_allowed_ua_prefixes,
                extra_blocked_ua_prefixes: payload.extra_blocked_ua_prefixes,
            },
        )
        .await
        .map_err(save_error)?;

    json_reply(&json!({
        "rules": saved.rules,
        "rulesVersion": saved.version,
        "rulesLoadState": saved.load_state,
        "rulesLastError": saved.last_error,
    }))
}

async fn reload_rules(store: &GuardStore, call: &TypedCall<ManagementRequest>) -> ApiResult {
    let reloaded = store.reload_rules(&call.host).await;
    json_reply(&json!({
        "rules": reloaded.rules,
        "rulesVersion": reloaded.version,
        "rulesLoadState": reloaded.load_state,
        "rulesLastError": reloaded.last_error,
    }))
}

async fn clear_audit(store: &GuardStore, call: &TypedCall<ManagementRequest>) -> ApiResult {
    let audit = store.clear_audit(&call.host).await?;
    let health = store.health_metrics().await;
    json_reply(&json!({
        "audit": audit,"insights":store.insights().snapshot(&call.host).await,"reviewFlags":audit.recent.iter().map(crate::insights::review).collect::<Vec<_>>(),
        "health": health,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SimulatePayload {
    #[serde(default)]
    account_id: String,
    #[serde(default)]
    custom_headers: Vec<String>,
    #[serde(default)]
    draft: Option<PolicyPayload>,
    #[serde(default = "default_provider")]
    provider: String,
    #[serde(default = "default_account_kind")]
    account_kind: String,
    #[serde(default = "default_operation")]
    operation: String,
    #[serde(default)]
    user_agent: String,
    #[serde(default)]
    originator: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    x_client_name: String,
    #[serde(default)]
    codex_header: bool,
    #[serde(default)]
    session_header: bool,
    #[serde(default)]
    thread_header: bool,
    #[serde(default = "default_endpoint")]
    endpoint: String,
}

fn default_provider() -> String {
    "openai".to_owned()
}

fn default_account_kind() -> String {
    "oauth".to_owned()
}

fn default_operation() -> String {
    "generate".to_owned()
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
        .map_err(|err| ApiError::invalid(format!("模拟请求格式无效: {err}")))?;
    let rules = store.get_rules(&call.host).await;

    let draft = payload
        .draft
        .map(|p| -> Result<_, ApiError> {
            Ok((
                GuardConfig::from_value(&p.config).map_err(ApiError::invalid)?,
                p.rules.validate_and_dedup().map_err(ApiError::invalid)?,
            ))
        })
        .transpose()?;
    let (config, dynamic) = draft
        .as_ref()
        .map(|(c, r)| (c, r))
        .unwrap_or((rules.config.as_ref().unwrap_or(config), &rules.rules));
    let mut synthetic_headers = Vec::with_capacity(4);
    if !payload.user_agent.trim().is_empty() {
        synthetic_headers.push(MiddlewareHeader {
            name: "user-agent".to_owned(),
            value: payload.user_agent.as_bytes().to_vec(),
        });
    }
    if !payload.originator.trim().is_empty() {
        synthetic_headers.push(MiddlewareHeader {
            name: "originator".to_owned(),
            value: payload.originator.as_bytes().to_vec(),
        });
    }
    if !payload.version.trim().is_empty() {
        synthetic_headers.push(MiddlewareHeader {
            name: "version".to_owned(),
            value: payload.version.as_bytes().to_vec(),
        });
    }
    if !payload.x_client_name.trim().is_empty() {
        synthetic_headers.push(MiddlewareHeader {
            name: "x-client-name".to_owned(),
            value: payload.x_client_name.as_bytes().to_vec(),
        });
    }
    for (present, name) in [
        (payload.codex_header, "x-codex-window-id"),
        (payload.session_header, "session-id"),
        (payload.thread_header, "thread-id"),
    ] {
        if present {
            synthetic_headers.push(MiddlewareHeader {
                name: name.into(),
                value: vec![b'1'],
            });
        }
    }
    if payload.custom_headers.len() > 64
        || payload.custom_headers.iter().any(|s| {
            !crate::config::header_name(s)
                || matches!(
                    s.to_ascii_lowercase().as_str(),
                    "user-agent" | "originator" | "version" | "x-client-name"
                )
        })
    {
        return Err(ApiError::invalid(
            "请填写额外的指纹头名称，身份信息使用专用输入框",
        ));
    }
    for name in &payload.custom_headers {
        synthetic_headers.push(MiddlewareHeader {
            name: name.clone(),
            value: vec![b'1'],
        });
    }
    let signals = HeaderSignals::from_middleware_headers(&synthetic_headers);

    let mut result = evaluate(
        signals,
        payload.endpoint.split('?').next().unwrap_or_default(),
        config,
        dynamic,
    );
    if synthetic_headers.is_empty() {
        result.reason = "missing_request_context";
        result.allowed = false;
    }

    let (effective_action, scope_reason) = if !config.enabled {
        ("bypassed_disabled", "护盾总开关已关闭")
    } else if payload.operation.eq_ignore_ascii_case("query")
        || crate::policy::catalog(payload.endpoint.split('?').next().unwrap_or_default())
    {
        ("bypassed_query", "只读目录/查询请求始终放行")
    } else if !GuardConfig::is_protected_provider(Some(payload.provider.as_str())) {
        ("bypassed_provider", "非 OpenAI 渠道，不受本插件限制")
    } else if payload.account_kind.eq_ignore_ascii_case("unknown") {
        (
            "bypassed_unknown_account",
            "账号类型无法确认：告警并放行，避免误伤 API Key 上游",
        )
    } else if !payload.account_kind.eq_ignore_ascii_case("oauth") {
        (
            "bypassed_non_oauth",
            "仅限制已确认的 OAuth 账号，API Key 上游放行",
        )
    } else if config.account_scope != crate::config::AccountScope::All
        && payload.account_id.trim().is_empty()
    {
        return Err(ApiError::invalid("请填写模拟账号 ID"));
    } else if !config.in_scope(payload.account_id.trim()) {
        ("bypassed_scope", "账号不在保护范围内")
    } else if synthetic_headers.is_empty()
        && config.missing_context_policy == crate::config::FallbackPolicy::AllowAndWarn
    {
        ("bypassed_context", "入口请求头为空，放行并告警")
    } else if result.allowed {
        ("allowed", "命中允许规则")
    } else if result.reason == "unrecognized_client" && config.observe_unknown {
        ("dry_run", "未识别客户端仅记录并放行")
    } else if config.dry_run {
        ("dry_run", "影子模式：记录违规但放行")
    } else {
        ("blocked", "排除 OAuth 候选，仅有受保护账号时返回 403")
    };

    json_reply(&json!({
        "effectiveAction": effective_action,
        "scopeReason": scope_reason,
        "core":crate::detector::engine_version(&payload.user_agent).map(|v|v.to_string()),
        "fingerprint":crate::detector::fingerprint_check(signals,config,result.category.as_str()),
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
