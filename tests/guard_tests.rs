//! 验证客户端识别、调度、观察及管理接口
use std::{collections::HashMap, sync::Arc, time::Duration};

use cpr_plugin_codex_client_guard::{
    PLUGIN_ID,
    account_cache::{AccountClassification, classify_runtime_account},
    config::{DynamicRules, FallbackPolicy, GuardConfig},
    detector::{
        ClientCategory, HeaderSignals, desktop_core_version, desktop_version_from_user_agent,
        evaluate, is_chatgpt_remote_client, parse_semver,
    },
    manifest, plugin,
};
use gateway_plugin_sdk::{
    CallContext, Contributions, ErrorCode, Frame, Handshake, Message, PROTOCOL_VERSION,
    PluginFault, RequestContext, Stage,
    call::{
        host::{
            AUTH_GET_RUNTIME, AuthGetRequest, AuthRuntimeAccount, LOG, LogResult, STATE_GET,
            STATE_PUT, StateGetRequest, StateGetResult, StatePutRequest, StatePutResult,
            StateRecord,
        },
        management::{ManagementRequest, ManagementResponse},
        middleware::MiddlewareHeader,
    },
    client::{PluginSession, SessionConfig, SessionError, read_frame, write_frame},
};
use serde_json::{Value, json};
use tokio::{
    io::{DuplexStream, ReadHalf, WriteHalf},
    task::JoinHandle,
};

const REAL_WINDOWS_DESKTOP_UA: &str =
    "Codex Desktop/0.179.0 (Windows 10.0.26300; x86_64) unknown (Codex Desktop; 26.1215.61830)";
const TUI_OVER_DESKTOP_UA: &str =
    "Codex Desktop/0.179.0 (Windows 10.0.26300; x86_64) unknown (codex-tui; 0.179.0)";
const REMOTE_OVER_DESKTOP_UA: &str =
    "Codex Desktop/0.179.0 (Windows 10.0.26300; x86_64) unknown (codex_chatgpt_ios_remote; 1.2.0)";

fn hdr(name: &str, value: &str) -> MiddlewareHeader {
    MiddlewareHeader {
        name: name.to_owned(),
        value: value.as_bytes().to_vec(),
    }
}

fn eval_headers(
    headers: &[MiddlewareHeader],
    endpoint: &str,
    config: &GuardConfig,
    rules: &DynamicRules,
) -> cpr_plugin_codex_client_guard::detector::InspectionResult {
    let signals = HeaderSignals::from_middleware_headers(headers);
    evaluate(signals, endpoint, config, rules)
}

fn sample_runtime_account(
    account_id: &str,
    provider_id: &str,
    authentication_kind: &str,
) -> AuthRuntimeAccount {
    AuthRuntimeAccount {
        account_id: account_id.to_owned(),
        provider_id: provider_id.to_owned(),
        credential_revision: 1,
        name: "acct".to_owned(),
        email: Some("acct@example.com".to_owned()),
        upstream_user_id: None,
        upstream_account_id: None,
        plan_type: Some("plus".to_owned()),
        authentication_kind: authentication_kind.to_owned(),
        enabled: true,
        credential_state: "ready".to_owned(),
        has_refresh_token: authentication_kind == "oauth",
        access_token_expires_at_ms: None,
        next_refresh_at_ms: None,
    }
}

// ---------------------------------------------------------------------------
// Manifest & Plugin Construction Tests
// ---------------------------------------------------------------------------

#[test]
fn manifest_validates_and_plugin_builds() {
    let parsed = manifest().expect("plugin.json should parse as a valid author manifest");
    assert_eq!(parsed.plugin_id().unwrap(), PLUGIN_ID);
    assert_eq!(parsed.version.to_string(), "0.5.2");
    let _built = plugin(GuardConfig::default()).expect("plugin should build against manifest");
}

#[test]
fn config_rejects_broad_or_malformed_rules() {
    assert!(
        GuardConfig::from_value(&json!({
            "extraAllowedUaPrefixes": ["codex"]
        }))
        .is_err()
    );

    assert!(
        GuardConfig::from_value(&json!({
            "extraAllowedUaPrefixes": ["Mozilla/"]
        }))
        .is_err()
    );

    assert!(
        GuardConfig::from_value(&json!({
            "extraAllowedUaPrefixes": ["abc"]
        }))
        .is_err()
    );

    assert!(
        GuardConfig::from_value(&json!({
            "blockedUaPrefixes": ["cu\u{0007}rl/"]
        }))
        .is_err()
    );

    assert!(
        GuardConfig::from_value(&json!({
            "unknownField": true
        }))
        .is_err()
    );

    let valid = GuardConfig::from_value(&json!({
        "extraAllowedUaPrefixes": ["Codex Desktop/", "codex desktop/"],
        "blockedUaPrefixes": ["curl/"]
    }))
    .expect("valid rules should parse and deduplicate");
    assert_eq!(valid.extra_allowed_ua_prefixes, vec!["Codex Desktop/"]);
    assert_eq!(valid.blocked_ua_prefixes, vec!["curl/"]);
}

// ---------------------------------------------------------------------------
// Real Production UA & CPR auth.rs Alignment Tests
// ---------------------------------------------------------------------------

#[test]
fn parses_real_windows_codex_desktop_ua() {
    assert_eq!(
        desktop_version_from_user_agent(REAL_WINDOWS_DESKTOP_UA),
        Some("26.1215.61830")
    );
    assert_eq!(
        desktop_core_version(REAL_WINDOWS_DESKTOP_UA),
        Some("0.179.0")
    );

    let strict_cfg = GuardConfig {
        strict_mode: true,
        ..GuardConfig::default()
    };
    let res = eval_headers(
        &[hdr("user-agent", REAL_WINDOWS_DESKTOP_UA)],
        "/v1/responses",
        &strict_cfg,
        &DynamicRules::default(),
    );
    assert!(res.allowed);
    assert_eq!(res.category, ClientCategory::Desktop);
    assert_eq!(res.client_name.as_deref(), Some("Codex Desktop"));
    assert_eq!(res.version.as_deref(), Some("26.1215.61830"));
}

#[test]
fn parses_tui_over_desktop_app_server_as_cli() {
    let cfg = GuardConfig {
        allow_desktop: false,
        allow_cli: true,
        strict_mode: true,
        ..GuardConfig::default()
    };
    let res = eval_headers(
        &[hdr("user-agent", TUI_OVER_DESKTOP_UA)],
        "/v1/responses",
        &cfg,
        &DynamicRules::default(),
    );
    assert!(res.allowed);
    assert_eq!(res.category, ClientCategory::Cli);
    assert_eq!(res.client_name.as_deref(), Some("codex-tui"));
    assert_eq!(res.version.as_deref(), Some("0.179.0"));
}

#[test]
fn parses_remote_over_desktop_app_server_without_falling_back_to_desktop() {
    assert!(is_chatgpt_remote_client("codex_chatgpt_ios_remote"));
    assert!(!is_chatgpt_remote_client("codex_chatgpt__remote"));
    assert!(!is_chatgpt_remote_client("codex_chatgpt_remote"));

    let deny_remote_cfg = GuardConfig {
        allow_desktop: true,
        allow_remote: false,
        ..GuardConfig::default()
    };
    let blocked = eval_headers(
        &[hdr("user-agent", REMOTE_OVER_DESKTOP_UA)],
        "/v1/responses",
        &deny_remote_cfg,
        &DynamicRules::default(),
    );
    assert!(!blocked.allowed);
    assert_eq!(blocked.category, ClientCategory::Remote);
    assert_eq!(blocked.reason, "remote_client_disabled");

    let strict_remote_cfg = GuardConfig {
        strict_mode: true,
        allow_remote: true,
        allow_remote_without_version: false,
        ..GuardConfig::default()
    };
    let allowed = eval_headers(
        &[hdr("user-agent", REMOTE_OVER_DESKTOP_UA)],
        "/v1/responses",
        &strict_remote_cfg,
        &DynamicRules::default(),
    );
    assert!(allowed.allowed);
    assert_eq!(allowed.category, ClientCategory::Remote);
    assert_eq!(allowed.version.as_deref(), Some("1.2.0"));

    // Remote without version is blocked in strict mode unless explicitly exempted.
    let no_ver_blocked = eval_headers(
        &[hdr("originator", "codex_chatgpt_web_remote")],
        "/v1/responses",
        &strict_remote_cfg,
        &DynamicRules::default(),
    );
    assert!(!no_ver_blocked.allowed);
    assert_eq!(no_ver_blocked.reason, "strict_version_required");

    let exempt_cfg = GuardConfig {
        allow_remote_without_version: true,
        ..strict_remote_cfg
    };
    let no_ver_allowed = eval_headers(
        &[hdr("originator", "codex_chatgpt_web_remote")],
        "/v1/responses",
        &exempt_cfg,
        &DynamicRules::default(),
    );
    assert!(no_ver_allowed.allowed);
}

#[test]
fn strict_semver_rejects_malformed_versions_and_bare_products() {
    assert_eq!(parse_semver("0.179.0").as_deref(), Some("0.179.0"));
    assert_eq!(
        parse_semver("26.1215.61830").as_deref(),
        Some("26.1215.61830")
    );
    assert_eq!(parse_semver("01.2.3"), None);
    assert_eq!(parse_semver("1.2.3-"), None);
    assert_eq!(parse_semver("1.2"), None);

    let strict_cfg = GuardConfig {
        strict_mode: true,
        ..GuardConfig::default()
    };
    let bare_cli = eval_headers(
        &[hdr("user-agent", "codex_cli_rs")],
        "/v1/responses",
        &strict_cfg,
        &DynamicRules::default(),
    );
    assert!(!bare_cli.allowed);
    assert_eq!(bare_cli.reason, "strict_version_required");

    let good_cli = eval_headers(
        &[hdr(
            "user-agent",
            "codex_cli_rs/0.118.0 (Mac OS 15.3.0; arm64) Apple_Terminal/455",
        )],
        "/v1/responses",
        &strict_cfg,
        &DynamicRules::default(),
    );
    assert!(good_cli.allowed);
    assert_eq!(good_cli.category, ClientCategory::Cli);
    assert_eq!(good_cli.version.as_deref(), Some("0.118.0"));
}

#[test]
fn detects_cross_header_spoofing_and_malformed_headers() {
    let cfg = GuardConfig::default();
    let rules = DynamicRules::default();

    // SDK UA paired with CLI originator -> conflicting_client_identity
    let spoofed = eval_headers(
        &[
            hdr("user-agent", "codex_sdk_ts/0.2.1"),
            hdr("originator", "codex_cli_rs"),
        ],
        "/v1/responses",
        &cfg,
        &rules,
    );
    assert!(!spoofed.allowed);
    assert_eq!(spoofed.reason, "conflicting_client_identity");

    // Duplicate conflicting User-Agent headers
    let dup_conflict = eval_headers(
        &[
            hdr("user-agent", REAL_WINDOWS_DESKTOP_UA),
            hdr("user-agent", "curl/8.7.1"),
        ],
        "/v1/responses",
        &cfg,
        &rules,
    );
    assert!(!dup_conflict.allowed);
    assert_eq!(dup_conflict.reason, "conflicting_client_identity");

    // Invalid UTF-8 bytes
    let invalid_utf8 = eval_headers(
        &[MiddlewareHeader {
            name: "user-agent".to_owned(),
            value: vec![0xff, 0xfe, b'x'],
        }],
        "/v1/responses",
        &cfg,
        &rules,
    );
    assert!(!invalid_utf8.allowed);
    assert_eq!(invalid_utf8.reason, "invalid_header_encoding");

    // Raw length > 4096 bytes
    let huge = eval_headers(
        &[MiddlewareHeader {
            name: "user-agent".to_owned(),
            value: vec![b'a'; 5000],
        }],
        "/v1/responses",
        &cfg,
        &rules,
    );
    assert!(!huge.allowed);
    assert_eq!(huge.reason, "header_too_long");
}

#[test]
fn respects_category_switches_blocklist_and_chat_completions_gate() {
    let mut cfg = GuardConfig::default();
    let rules = DynamicRules::default();

    cfg.allow_sdk = false;
    let sdk = eval_headers(
        &[hdr("user-agent", "codex_sdk_ts/0.3.0")],
        "/v1/responses",
        &cfg,
        &rules,
    );
    assert!(!sdk.allowed);
    assert_eq!(sdk.category, ClientCategory::Sdk);
    assert_eq!(sdk.reason, "sdk_client_disabled");

    // IDE allowed by default
    let ide = eval_headers(
        &[hdr("user-agent", "codex_vscode/0.5.1")],
        "/v1/responses",
        &cfg,
        &rules,
    );
    assert!(ide.allowed);
    assert_eq!(ide.category, ClientCategory::Ide);

    // Blocklist beats everything
    let rules_with_block = DynamicRules {
        extra_allowed_ua_prefixes: vec!["Codex Desktop/".to_owned()],
        extra_blocked_ua_prefixes: vec!["Codex Desktop/0.179.0".to_owned()],
    };
    let blocked = eval_headers(
        &[hdr("user-agent", REAL_WINDOWS_DESKTOP_UA)],
        "/v1/responses",
        &cfg,
        &rules_with_block,
    );
    assert!(!blocked.allowed);
    assert_eq!(blocked.reason, "blocked_ua_prefix");

    // Optional Chat Completions block
    cfg.block_chat_completions = true;
    let chat = eval_headers(
        &[hdr("user-agent", REAL_WINDOWS_DESKTOP_UA)],
        "/v1/chat/completions",
        &cfg,
        &rules,
    );
    assert!(!chat.allowed);
    assert_eq!(chat.reason, "chat_completions_blocked");
}

#[test]
fn classifies_runtime_accounts_accurately() {
    assert_eq!(
        classify_runtime_account(&sample_runtime_account("a1", "openai", "oauth")),
        AccountClassification::OpenAiOAuth
    );
    assert_eq!(
        classify_runtime_account(&sample_runtime_account("a2", "openai", "api_key")),
        AccountClassification::OpenAiApiKey
    );
    assert_eq!(
        classify_runtime_account(&sample_runtime_account("a3", "antigravity", "oauth")),
        AccountClassification::Other
    );
    assert_eq!(
        classify_runtime_account(&sample_runtime_account("a4", "openai", "custom_unknown")),
        AccountClassification::Unknown
    );
}

// ---------------------------------------------------------------------------
// Full Protocol v7 Mock-Host Integration Harness
// ---------------------------------------------------------------------------

struct MockHost {
    reader: ReadHalf<DuplexStream>,
    writer: WriteHalf<DuplexStream>,
    accounts: HashMap<String, AuthRuntimeAccount>,
    state: HashMap<(String, String), (Value, u64)>,

    auth_calls: usize,
    log_calls: usize,
    fail_auth_lookup: bool,
}

impl MockHost {
    async fn start(config: GuardConfig) -> (Self, JoinHandle<Result<(), SessionError>>) {
        let parsed = manifest().unwrap();
        let contributes: Contributions = parsed.contributes.clone();
        let built = plugin(config.clone()).unwrap();

        let (host_stream, plugin_stream) = tokio::io::duplex(256 * 1024);
        let (plugin_reader, plugin_writer) = tokio::io::split(plugin_stream);
        let task = tokio::spawn(async move {
            PluginSession::accept(
                plugin_reader,
                plugin_writer,
                SessionConfig {
                    maximum_stream_chunk_bytes: 64 * 1024,
                    maximum_calls: 8,
                    maximum_callbacks: 8,
                    maximum_buffered_stream_chunks: 16,
                    handshake_timeout: Duration::from_secs(2),
                },
            )
            .await?
            .run(built)
            .await
        });

        let (mut reader, mut writer) = tokio::io::split(host_stream);
        write_frame(
            &mut writer,
            &Frame::control(Message::Hello {
                handshake: Handshake {
                    protocol_version: PROTOCOL_VERSION,
                    artifact_sha256: "b".repeat(64),
                    plugin_id: PLUGIN_ID.to_owned(),
                    instance_id: "inst-1".to_owned(),
                    generation: 1,
                    incarnation: "inc-1".to_owned(),
                    configuration: serde_json::to_value(&config).unwrap(),
                    contributes,
                },
            }),
        )
        .await
        .unwrap();

        let ready = read_frame(&mut reader).await.unwrap();
        assert!(matches!(
            ready,
            Frame {
                message: Message::Ready {
                    protocol_version: PROTOCOL_VERSION,
                    ..
                },
                ..
            }
        ));

        (
            Self {
                reader,
                writer,
                accounts: HashMap::new(),
                state: HashMap::new(),

                auth_calls: 0,
                log_calls: 0,
                fail_auth_lookup: false,
            },
            task,
        )
    }

    async fn call(
        &mut self,
        id: u64,
        method: &str,
        stage: Stage,
        request_ctx: Option<RequestContext>,
        params: Value,
        payload: Vec<u8>,
    ) -> Frame {
        // Protocol v7: host-initiated call ids must be odd and strictly increasing.
        let req_id = params["request_id"]
            .as_str()
            .or(params["data"]["request_id"].as_str())
            .map(String::from);
        write_frame(
            &mut self.writer,
            &Frame {
                message: Message::Call {
                    id,
                    method: method.to_owned(),
                    context: CallContext {
                        request: request_ctx.map(Arc::new),
                        call_id: id,
                        instance_id: "inst-1".to_owned(),
                        generation: 1,
                        incarnation: "inc-1".to_owned(),
                        stage,
                        timeout_ms: 1_000,
                        resource_stream: false,
                        resource_scope_id: format!("scope-{id}"),
                        request_id: req_id,
                        attempt_id: (stage == Stage::Scheduling).then(|| format!("att-{id}")),
                        account_id: None,
                        credential_revision: None,
                    },
                    params,
                },
                payload,
            },
        )
        .await
        .unwrap();

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let frame = read_frame(&mut self.reader).await.unwrap();

                match frame.message {
                    Message::Suspend { .. } | Message::CallbackConsumed { .. } => {}
                    Message::Resume { id: rid, epoch } => {
                        write_frame(
                            &mut self.writer,
                            &Frame::control(Message::Resumed { id: rid, epoch }),
                        )
                        .await
                        .unwrap();
                    }
                    Message::Callback {
                        id: cb_id,
                        method: cb_method,
                        params: cb_params,
                        ..
                    } => {
                        self.handle_callback(cb_id, &cb_method, cb_params, frame.payload)
                            .await;
                    }
                    Message::Result {
                        id: response_id, ..
                    }
                    | Message::Error {
                        id: response_id, ..
                    } => {
                        assert_eq!(response_id, id);
                        return frame;
                    }
                    other => panic!("unexpected frame from plugin: {other:?}"),
                }
            }
        })
        .await
        .expect("timed out waiting for plugin call response")
    }

    async fn handle_callback(&mut self, cb_id: u64, method: &str, params: Value, payload: Vec<u8>) {
        match method {
            "host.client.verify" => {
                assert_eq!(params, json!({}));
                let data: Value = serde_json::from_slice(&payload).unwrap();
                let key = match data["authorization"].as_str().unwrap() {
                    "Bearer local-a" => KEY_A,
                    "Bearer local-b" => KEY_B,
                    _ => panic!("unexpected fixture"),
                };
                write_frame(
                    &mut self.writer,
                    &Frame {
                        message: Message::Result {
                            id: cb_id,
                            result: json!({}),
                        },
                        payload: serde_json::to_vec(&json!({"client_key_id":key})).unwrap(),
                    },
                )
                .await
                .unwrap();
            }
            "host.keys.list" => {
                assert!(payload.is_empty());
                assert_eq!(params, json!({"limit":50,"cursor":null}));
                write_frame(&mut self.writer,&Frame::control(Message::Result{id:cb_id,result:json!({"keys":[{"id":KEY_A,"name":"Key A","enabled":true}],"next_cursor":"next"})})).await.unwrap();
            }
            AUTH_GET_RUNTIME => {
                self.auth_calls += 1;
                // Strictly verify CPR binary payload contract: params == {}, request in payload.
                assert_eq!(
                    params,
                    json!({}),
                    "host.auth.get_runtime must send empty params"
                );
                if self.fail_auth_lookup {
                    write_frame(
                        &mut self.writer,
                        &Frame::control(Message::Error {
                            id: cb_id,
                            error: PluginFault::new(ErrorCode::Upstream, "auth unavailable"),
                        }),
                    )
                    .await
                    .unwrap();
                    return;
                }
                let req: AuthGetRequest = serde_json::from_slice(&payload)
                    .expect("host.auth.get_runtime payload must deserialize as AuthGetRequest");
                if let Some(acct) = self.accounts.get(&req.account_id) {
                    write_frame(
                        &mut self.writer,
                        &Frame {
                            message: Message::Result {
                                id: cb_id,
                                result: json!({}),
                            },
                            payload: serde_json::to_vec(acct).unwrap(),
                        },
                    )
                    .await
                    .unwrap();
                } else {
                    write_frame(
                        &mut self.writer,
                        &Frame::control(Message::Error {
                            id: cb_id,
                            error: PluginFault::new(ErrorCode::InvalidInput, "account not found"),
                        }),
                    )
                    .await
                    .unwrap();
                }
            }
            STATE_GET => {
                let req: StateGetRequest = serde_json::from_value(params).unwrap();
                let record = self
                    .state
                    .get(&(req.namespace, req.key))
                    .map(|(value, version)| StateRecord {
                        value: value.clone(),
                        version: *version,
                        schema_version: 1,
                    });
                write_frame(
                    &mut self.writer,
                    &Frame {
                        message: Message::Result {
                            id: cb_id,
                            result: serde_json::to_value(StateGetResult { record }).unwrap(),
                        },
                        payload: Vec::new(),
                    },
                )
                .await
                .unwrap();
            }
            gateway_plugin_sdk::call::host::STATE_DELETE => {
                let req: gateway_plugin_sdk::call::host::StateDeleteRequest =
                    serde_json::from_value(params).unwrap();
                let key = (req.namespace, req.key);
                assert_eq!(self.state.get(&key).unwrap().1, req.expected_version);
                self.state.remove(&key);
                write_frame(
                    &mut self.writer,
                    &Frame::control(Message::Result {
                        id: cb_id,
                        result: json!({"deleted":true}),
                    }),
                )
                .await
                .unwrap();
            }
            STATE_PUT => {
                let req: StatePutRequest = serde_json::from_value(params).unwrap();
                let key = (req.namespace, req.key);
                let current_version = self.state.get(&key).map(|(_, v)| *v);
                if current_version != req.expected_version {
                    write_frame(
                        &mut self.writer,
                        &Frame::control(Message::Error {
                            id: cb_id,
                            error: PluginFault::new(ErrorCode::Conflict, "cas mismatch"),
                        }),
                    )
                    .await
                    .unwrap();
                } else {
                    let next_version = current_version.unwrap_or(0) + 1;
                    self.state.insert(key, (req.value, next_version));
                    write_frame(
                        &mut self.writer,
                        &Frame {
                            message: Message::Result {
                                id: cb_id,
                                result: serde_json::to_value(StatePutResult {
                                    version: next_version,
                                })
                                .unwrap(),
                            },
                            payload: Vec::new(),
                        },
                    )
                    .await
                    .unwrap();
                }
            }
            LOG => {
                self.log_calls += 1;
                write_frame(
                    &mut self.writer,
                    &Frame {
                        message: Message::Result {
                            id: cb_id,
                            result: serde_json::to_value(LogResult { recorded: true }).unwrap(),
                        },
                        payload: Vec::new(),
                    },
                )
                .await
                .unwrap();
            }
            other => panic!("unexpected callback from plugin: {other}"),
        }
    }

    async fn shutdown(mut self, task: JoinHandle<Result<(), SessionError>>) {
        write_frame(&mut self.writer, &Frame::control(Message::Shutdown))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("shutdown timed out")
            .expect("plugin task panicked")
            .expect("plugin session exited with error");
    }
}

fn request_context(headers: Vec<MiddlewareHeader>) -> RequestContext {
    RequestContext {
        method: "POST".to_owned(),
        uri: "/v1/responses".to_owned(),
        http_version: "HTTP/2.0".to_owned(),
        headers,
        peer_addr: Some("127.0.0.1:45678".to_owned()),
        client_ip: Some("223.166.68.125".to_owned()),
    }
}

#[tokio::test]
async fn integration_management_cas_rules_validation_and_simulate() {
    let (mut host, task) = MockHost::start(GuardConfig::default()).await;

    // 1. GET api/overview
    let frame = host
        .call(
            1,
            "management.handle",
            Stage::Management,
            None,
            serde_json::to_value(ManagementRequest {
                headers: Vec::new(),
                method: "GET".to_owned(),
                path: "api/overview".to_owned(),
                query: String::new(),
                content_type: None,
            })
            .unwrap(),
            Vec::new(),
        )
        .await;
    let (res, payload) = match frame {
        Frame {
            message: Message::Result { id: 1, result },
            payload,
        } => (result, payload),
        other => panic!("unexpected overview reply: {other:?}"),
    };
    let mgmt_res: ManagementResponse = serde_json::from_value(res).unwrap();
    assert_eq!(mgmt_res.status, 200);
    let overview: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(overview["rulesLoadState"], "ready");
    assert!(overview["rulesVersion"].is_null());

    // 2. POST api/rules with missing field -> 400 invalid_request
    let frame = host
        .call(
            3,
            "management.handle",
            Stage::Management,
            None,
            serde_json::to_value(ManagementRequest {
                headers: Vec::new(),
                method: "POST".to_owned(),
                path: "api/rules".to_owned(),
                query: String::new(),
                content_type: Some("application/json".to_owned()),
            })
            .unwrap(),
            serde_json::to_vec(&json!({
                "expectedVersion": null,
                "extraAllowedUaPrefixes": ["MyInternalCodex/"]
            }))
            .unwrap(),
        )
        .await;
    let Frame {
        message: Message::Result { result, .. },
        ..
    } = frame
    else {
        panic!("expected management Result");
    };
    let mgmt_res: ManagementResponse = serde_json::from_value(result).unwrap();
    assert_eq!(mgmt_res.status, 400);

    // 3. POST api/rules with valid CAS -> 200, version = 1
    let frame = host
        .call(
            5,
            "management.handle",
            Stage::Management,
            None,
            serde_json::to_value(ManagementRequest {
                headers: Vec::new(),
                method: "POST".to_owned(),
                path: "api/rules".to_owned(),
                query: String::new(),
                content_type: Some("application/json".to_owned()),
            })
            .unwrap(),
            serde_json::to_vec(&json!({
                "expectedVersion": null,
                "extraAllowedUaPrefixes": ["MyInternalCodex/"],
                "extraBlockedUaPrefixes": ["BadBot/"]
            }))
            .unwrap(),
        )
        .await;
    let Frame {
        message: Message::Result { result, .. },
        payload,
    } = frame
    else {
        panic!("expected management Result");
    };
    let mgmt_res: ManagementResponse = serde_json::from_value(result).unwrap();
    assert_eq!(mgmt_res.status, 200);
    let saved: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(saved["rulesVersion"], 1);

    // 4. POST api/rules with stale expectedVersion=null -> 409 conflict
    let frame = host
        .call(
            7,
            "management.handle",
            Stage::Management,
            None,
            serde_json::to_value(ManagementRequest {
                headers: Vec::new(),
                method: "POST".to_owned(),
                path: "api/rules".to_owned(),
                query: String::new(),
                content_type: Some("application/json".to_owned()),
            })
            .unwrap(),
            serde_json::to_vec(&json!({
                "expectedVersion": null,
                "extraAllowedUaPrefixes": [],
                "extraBlockedUaPrefixes": []
            }))
            .unwrap(),
        )
        .await;
    let Frame {
        message: Message::Result { result, .. },
        ..
    } = frame
    else {
        panic!("expected management Result");
    };
    let mgmt_res: ManagementResponse = serde_json::from_value(result).unwrap();
    assert_eq!(mgmt_res.status, 409);

    // 5. POST api/simulate verifies full scope + dynamic allowlist
    let frame = host
        .call(
            9,
            "management.handle",
            Stage::Management,
            None,
            serde_json::to_value(ManagementRequest {
                headers: Vec::new(),
                method: "POST".to_owned(),
                path: "api/simulate".to_owned(),
                query: String::new(),
                content_type: Some("application/json".to_owned()),
            })
            .unwrap(),
            serde_json::to_vec(&json!({
                "provider": "openai",
                "accountKind": "oauth",
                "operation": "generate",
                "userAgent": "MyInternalCodex/1.0.0",
                "endpoint": "/v1/responses"
            }))
            .unwrap(),
        )
        .await;
    let Frame {
        message: Message::Result { result, .. },
        payload,
    } = frame
    else {
        panic!("expected management Result");
    };
    let mgmt_res: ManagementResponse = serde_json::from_value(result).unwrap();
    assert_eq!(mgmt_res.status, 200);
    let sim: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(sim["effectiveAction"], "allowed");
    assert_eq!(sim["result"]["reason"], "allowed_custom_ua");

    host.shutdown(task).await;
}

#[test]
fn conflicts_never_fall_back_to_desktop_or_custom_rules() {
    let cfg = GuardConfig {
        allow_cli: false,
        allow_remote: false,
        extra_allowed_ua_prefixes: vec!["Codex Desktop/".into()],
        ..GuardConfig::default()
    };
    for headers in [
        vec![
            hdr("user-agent", TUI_OVER_DESKTOP_UA),
            hdr("version", "9.0.0"),
        ],
        vec![
            hdr("user-agent", REAL_WINDOWS_DESKTOP_UA),
            hdr("x-client-name", "codex_chatgpt_web_remote"),
        ],
        vec![hdr(
            "user-agent",
            &format!("{REAL_WINDOWS_DESKTOP_UA} (codex_chatgpt_ios_remote; 1.2.3)"),
        )],
        vec![hdr(
            "user-agent",
            &format!("{REAL_WINDOWS_DESKTOP_UA} codex_sdk_ts/1.0.0"),
        )],
        vec![hdr("user-agent", "codex_cli_rs/1.0.0 codex_vscode/1.0.1")],
    ] {
        let result = eval_headers(&headers, "/v1/responses", &cfg, &DynamicRules::default());
        assert_eq!(result.reason, "conflicting_client_identity");
    }
    for ua in [REMOTE_OVER_DESKTOP_UA, TUI_OVER_DESKTOP_UA] {
        assert!(
            !eval_headers(
                &[hdr("user-agent", ua)],
                "/v1/responses",
                &cfg,
                &DynamicRules::default()
            )
            .allowed
        );
    }
    assert!(GuardConfig::from_value(&json!({"blockedUaPrefixes":["curl\r\n"]})).is_err());
}

impl MockHost {
    async fn overview(&mut self, id: u64) -> Value {
        let frame = self
            .call(
                id,
                "management.handle",
                Stage::Management,
                None,
                serde_json::to_value(ManagementRequest {
                    headers: vec![],
                    method: "GET".into(),
                    path: "api/overview".into(),
                    query: String::new(),
                    content_type: None,
                })
                .unwrap(),
                vec![],
            )
            .await;
        assert!(matches!(frame.message, Message::Result { .. }));
        serde_json::from_slice(&frame.payload).unwrap()
    }

    async fn schedule(&mut self, id: u64, ctx: Option<RequestContext>, ids: &[&str]) -> Value {
        let candidates:Vec<_>=ids.iter().map(|a|json!({"account_id":a,"session_bound":false,"role":"ordinary","available":true,"weight":1,"in_flight":0,"maximum_concurrency":1})).collect();
        let frame=self.call(id,"policy.schedule_account",Stage::Scheduling,ctx,json!({"request_id":format!("r{id}"),"attempt_index":1,"model":"gpt-test","provider":"openai","candidates":candidates}),vec![]).await;
        assert!(frame.payload.is_empty());
        match frame.message {
            Message::Result { result, .. } => result,
            other => panic!("{other:?}"),
        }
    }
    async fn observe(&mut self, id: u64, ua: &str, account: &str, operation: &str) {
        self.observe_key(id, ua, account, operation, None).await
    }
    async fn observe_key(
        &mut self,
        id: u64,
        ua: &str,
        account: &str,
        operation: &str,
        key: Option<&str>,
    ) {
        let frame=self.call(id,"observer.observe",Stage::Observation,Some(context(ua)),json!({"event":"request_completed","data":{
            "event_id":format!("e{id}"),"request_id":format!("r{id}"),"config_revision":4,"operation":operation,
            "client_key_id":key,"account_id":account,"provider":"openai","completed_at_ms":125,"usage":{},
            "terminal":{"outcome":"succeeded","send_state":"sent","attempt_count":2}
        }}),vec![]).await;
        assert!(matches!(frame.message, Message::Result { .. }), "{frame:?}");
    }
    async fn save(&mut self, id: u64, data: Value) -> u16 {
        let frame=self.call(id,"management.handle",Stage::Management,None,json!({"method":"POST","path":"api/policy","headers":[],"query":"","content_type":"application/json"}),serde_json::to_vec(&data).unwrap()).await;
        match frame.message {
            Message::Result { result, .. } => {
                serde_json::from_value::<ManagementResponse>(result)
                    .unwrap()
                    .status
            }
            other => panic!("{other:?}"),
        }
    }
    fn seed(&mut self) {
        for (id, kind) in [("acct", "oauth"), ("key", "api_key")] {
            self.accounts
                .insert(id.into(), sample_runtime_account(id, "openai", kind));
        }
    }
}
fn context(ua: &str) -> RequestContext {
    request_context(vec![hdr("user-agent", ua)])
}

#[tokio::test]
async fn shadow_delegates_without_lookup_and_observes_final_oauth_once() {
    let (mut h, task) = MockHost::start(GuardConfig::default()).await;
    h.seed();
    assert_eq!(
        h.schedule(1, Some(context("curl/8")), &["acct"]).await["decision"],
        "delegate"
    );
    assert_eq!(h.auth_calls, 0);
    h.observe(3, "curl/8", "acct", "query").await;
    assert_eq!(h.auth_calls, 0);
    h.observe(5, "curl/8", "key", "generate").await;
    h.observe(7, REAL_WINDOWS_DESKTOP_UA, "acct", "generate")
        .await;
    h.observe(9, "curl/8", "acct", "generate").await;
    let o = h.overview(11).await;
    assert_eq!(o["audit"]["totalChecked"], 2);
    assert_eq!(o["audit"]["totalAllowed"], 1);
    assert_eq!(o["audit"]["totalDryRun"], 1);
    assert_eq!(o["audit"]["totalBlocked"], 0);
    assert_eq!(h.log_calls, 1);
    h.shutdown(task).await;
}
#[tokio::test]
async fn scheduler_filters_only_confirmed_oauth_and_skips_catalog_and_internal() {
    let (mut h, task) = MockHost::start(GuardConfig {
        dry_run: false,
        observe_unknown: false,
        missing_context_policy: FallbackPolicy::Block,
        ..Default::default()
    })
    .await;
    h.seed();
    let bad = || Some(context("curl/8"));
    assert_eq!(
        h.schedule(1, bad(), &["acct", "key"]).await,
        json!({"decision":"delegate_filtered","exclude_account_ids":["acct"]})
    );
    assert_eq!(h.schedule(3, bad(), &["acct"]).await["decision"], "reject");
    assert_eq!(h.schedule(5, bad(), &["key"]).await["decision"], "delegate");
    assert_eq!(
        h.schedule(7, Some(context(REAL_WINDOWS_DESKTOP_UA)), &["acct"])
            .await["decision"],
        "delegate"
    );
    assert_eq!(h.schedule(9, None, &["acct"]).await["decision"], "delegate");
    let mut ctx = context("curl/8");
    ctx.uri = "/v1/models?client_version=0.179.0".into();
    assert_eq!(
        h.schedule(11, Some(ctx), &["acct"]).await["decision"],
        "delegate"
    );
    assert_eq!(
        h.schedule(13, Some(request_context(vec![])), &["acct"])
            .await["decision"],
        "reject"
    );
    h.fail_auth_lookup = true;
    assert_eq!(
        h.schedule(15, bad(), &["acct"]).await["decision"],
        "delegate"
    );
    let o = h.overview(17).await;
    assert_eq!(o["audit"]["totalBlocked"], 2);
    assert_eq!(o["health"]["unknownAccountCount"], 1);
    assert_eq!(o["health"]["filteredSchedules"], 1);
    h.shutdown(task).await;
}
#[tokio::test]
async fn policy_is_atomic_validated_and_survives_restart() {
    let (mut h, task) = MockHost::start(GuardConfig::default()).await;
    h.seed();
    h.state.insert(
        ("rules".into(), "current".into()),
        (
            json!({"extraAllowedUaPrefixes":["Legacy/"],"extraBlockedUaPrefixes":[]}),
            17,
        ),
    );
    let o = h.overview(1).await;
    assert_eq!(o["rules"]["extraAllowedUaPrefixes"][0], "Legacy/");
    let mut data = json!({"config":o["config"],"rules":o["rules"],"expectedVersion":null});
    data["config"]["dryRun"] = json!(false);
    data["config"]["allowDesktop"] = json!(false);
    data["config"]["blockedUaPrefixes"] = json!(["x"]);
    assert_eq!(h.save(3, data.clone()).await, 400);
    data["config"]["blockedUaPrefixes"] = json!([]);
    assert_eq!(h.save(5, data.clone()).await, 200);
    assert_eq!(h.save(7, data).await, 409);
    assert_eq!(
        h.schedule(9, Some(context(REAL_WINDOWS_DESKTOP_UA)), &["acct"])
            .await["decision"],
        "reject"
    );
    let saved = h.state.clone();
    h.shutdown(task).await;
    let (mut h, task) = MockHost::start(GuardConfig::default()).await;
    h.state = saved;
    h.seed();
    assert_eq!(
        h.schedule(1, Some(context("Legacy/1")), &["acct"]).await["decision"],
        "delegate"
    );
    assert_eq!(
        h.schedule(3, Some(context(REAL_WINDOWS_DESKTOP_UA)), &["acct"])
            .await["decision"],
        "reject"
    );
    h.shutdown(task).await;
}
#[tokio::test]
async fn old_audit_counts_are_preserved_once() {
    let (mut h, task) = MockHost::start(GuardConfig::default()).await;
    h.seed();
    h.state.insert(("guard".into(),"rules".into()),(json!({"kind":"rules","extraAllowedUaPrefixes":["Custom/"],"extraBlockedUaPrefixes":[]}),7));
    h.state.insert(("guard".into(),"audit".into()),(json!({"kind":"audit","totalChecked":100,"totalAllowed":90,"totalBlocked":8,"totalDryRun":2,"recent":[]}),12));
    h.observe(1, "Custom/1.2", "acct", "generate").await;
    h.observe(3, "curl/8", "acct", "generate").await;
    let state = h.overview(5).await;
    assert_eq!(state["audit"]["totalChecked"], 102);
    assert_eq!(state["audit"]["totalAllowed"], 91);
    assert_eq!(state["audit"]["totalDryRun"], 3);
    assert_eq!(h.overview(7).await["audit"], state["audit"]);
    h.shutdown(task).await;
}

impl MockHost {
    async fn manage(&mut self, id: u64, path: &str, body: Value) -> (u16, Value) {
        let frame=self.call(id,"management.handle",Stage::Management,None,json!({"method":"POST","path":path,"headers":[],"query":"","content_type":"application/json"}),serde_json::to_vec(&body).unwrap()).await;
        let Message::Result { result, .. } = frame.message else {
            panic!("management failed")
        };
        (
            serde_json::from_value::<ManagementResponse>(result)
                .unwrap()
                .status,
            serde_json::from_slice(&frame.payload).unwrap(),
        )
    }
}
#[tokio::test]
async fn draft_preview_isolated_and_empty_context_matches_runtime() {
    let (mut h, task) = MockHost::start(GuardConfig::default()).await;
    let o = h.overview(1).await;
    let mut draft = json!({"config":o["config"],"rules":o["rules"],"expectedVersion":null});
    draft["config"]["dryRun"] = json!(false);
    draft["config"]["allowDesktop"] = json!(false);
    let (code, preview) = h
        .manage(
            3,
            "api/simulate",
            json!({"draft":draft,"userAgent":REAL_WINDOWS_DESKTOP_UA}),
        )
        .await;
    assert_eq!(code, 200);
    assert_eq!(preview["effectiveAction"], "blocked");
    assert_eq!(
        h.manage(5, "api/simulate", json!({})).await.1["effectiveAction"],
        "bypassed_context"
    );
    draft["rules"]["extraAllowedUaPrefixes"] = json!(["Codex"]);
    assert_eq!(
        h.manage(7, "api/simulate", json!({"draft":draft})).await.0,
        400
    );
    let after = h.overview(9).await;
    for k in ["rulesVersion", "config", "rules", "audit", "reviewFlags"] {
        assert_eq!(after[k], o[k]);
    }
    assert!(h.state.is_empty());
    assert_eq!(h.auth_calls, 0);
    h.shutdown(task).await;
}
#[tokio::test]
async fn segmented_history_session_review_and_reset() {
    let (mut h, task) = MockHost::start(GuardConfig {
        allow_desktop: false,
        ..Default::default()
    })
    .await;
    h.seed();
    h.observe(1, REAL_WINDOWS_DESKTOP_UA, "acct", "generate")
        .await;
    h.observe(3, "curl/8", "acct", "generate").await;
    h.observe(5, "codex_cli_rs/0.179.0", "acct", "generate")
        .await;
    let o = h.overview(7).await;
    assert_eq!(
        o["insights"]["session"]["clients"]["desktop"],
        json!([0, 1, 0, 1])
    );
    assert_eq!(o["insights"]["day"]["review"], 1);
    assert_eq!(o["reviewFlags"], json!([false, true]));
    assert_eq!(o["insights"]["history"]["totalChecked"], 3);
    let saved = h.state.clone();
    let packed = saved
        .get(&("insights5".into(), "current".into()))
        .unwrap()
        .0
        .to_string();
    assert!(!packed.contains("Codex") && !packed.contains("curl"));
    h.shutdown(task).await;
    let (mut h, task) = MockHost::start(GuardConfig::default()).await;
    h.state = saved;
    h.seed();
    let o = h.overview(1).await;
    assert_eq!(o["insights"]["session"]["totalChecked"], 0);
    assert_eq!(o["insights"]["day"]["totalChecked"], 3);
    h.observe(3, REAL_WINDOWS_DESKTOP_UA, "acct", "generate")
        .await;
    let o = h.overview(5).await;
    assert_eq!(o["insights"]["day"]["totalChecked"], 4);
    assert_eq!(o["insights"]["session"]["totalAllowed"], 1);
    assert_eq!(h.manage(7, "api/audit/clear", json!({})).await.0, 200);
    let reset = h.overview(9).await;
    assert_eq!(reset["audit"]["totalChecked"], 0);
    assert_eq!(reset["insights"]["history"]["totalChecked"], 0);
    assert!(reset["audit"]["recent"].as_array().unwrap().is_empty());
    h.shutdown(task).await;
}
#[tokio::test]
async fn downgrade_keeps_audit_and_does_not_recreate_namespace() {
    let (mut h, task) = MockHost::start(GuardConfig::default()).await;
    h.seed();
    h.observe(1, "curl/8", "acct", "generate").await;
    assert_eq!(
        h.manage(3, "api/insights/downgrade", json!({})).await.0,
        400
    );
    assert_eq!(
        h.manage(5, "api/insights/downgrade", json!({"confirm":true}))
            .await
            .0,
        200
    );
    h.observe(7, "curl/8", "acct", "generate").await;
    let o = h.overview(9).await;
    assert_eq!(o["audit"]["totalChecked"], 2);
    assert_eq!(o["insights"]["paused"], true);
    assert!(
        !h.state
            .contains_key(&("insights5".into(), "current".into()))
    );
    h.shutdown(task).await;
}

#[test]
fn official_variants_and_independent_switches() {
    let mut cfg = GuardConfig::default();
    let check = |p: &str, c: &GuardConfig| {
        eval_headers(
            &[hdr("user-agent", &format!("{p}/0.179.0"))],
            "/v1/responses",
            c,
            &DynamicRules::default(),
        )
    };
    for (name, cat) in [
        ("codex_exec", "exec"),
        ("codex_sdk_ts", "sdk"),
        ("codex_python_sdk", "sdk"),
        ("codex_vscode_copilot", "ide"),
        ("codex_app", "desktop"),
        ("codex_chatgpt_desktop", "desktop"),
        ("codex_atlas", "desktop"),
        ("codex_mcp_server", "mcp"),
    ] {
        let res = check(name, &cfg);
        assert!(res.allowed, "{name}");
        assert_eq!(res.category.as_str(), cat);
    }
    cfg.allow_sdk = false;
    cfg.allow_cli = false;
    assert!(check("codex_exec", &cfg).allowed);
    assert!(!check("codex_sdk_ts", &cfg).allowed);
    assert!(check("codex-app-server-sdk", &cfg).allowed);
    cfg.allow_app_server = false;
    assert!(!check("codex-app-server-sdk", &cfg).allowed);
    assert!(check("codex_mcp_server", &cfg).allowed);
    cfg.allow_app_server = true;
    cfg.allow_mcp = false;
    assert!(check("codex-app-server", &cfg).allowed);
    assert!(!check("codex_mcp_server", &cfg).allowed);
}

#[test]
fn core_bounds_ignore_desktop_app_and_prerelease() {
    let c = GuardConfig::from_value(&json!({"minCore":"0.179.0","maxCore":"0.179.0"})).unwrap();
    let check = |v: &str| {
        eval_headers(
            &[
                hdr("user-agent", &REAL_WINDOWS_DESKTOP_UA.replace("0.179.0", v)),
                hdr("version", "26.1215.61830"),
            ],
            "/v1/responses",
            &c,
            &DynamicRules::default(),
        )
    };
    assert!(check("0.179.0-alpha.5.1").allowed);
    assert_eq!(check("0.180.0").reason, "core_too_new");
    assert_eq!(check("0.178.0").reason, "core_too_old");
    assert_eq!(check("invalid").reason, "core_version_missing");
    assert!(GuardConfig::from_value(&json!({"minCore":"1.0.0","maxCore":"0.9.0"})).is_err());
    assert!(GuardConfig::from_value(&json!({"minCore":"0.1"})).is_err());
}
#[test]
fn combined_rules_are_asymmetric_and_cannot_override_conflicts() {
    let c = GuardConfig::from_value(
        &json!({"allowPairs":["Example | Widget/ | Tool/"],"denyPairs":["denied | badtool/"]}),
    )
    .unwrap();
    let check = |o: &str, u: &str| {
        eval_headers(
            &[hdr("originator", o), hdr("user-agent", u)],
            "/v1/responses",
            &c,
            &DynamicRules::default(),
        )
    };
    assert!(check("example", "widget/2 Tool/1").allowed);
    assert!(!check("other", "Widget/1 Tool/1").allowed);
    assert!(!check("Example", "Widget/1").allowed);
    assert_eq!(
        check("denied", REAL_WINDOWS_DESKTOP_UA).reason,
        "blocked_pair"
    );
    assert_eq!(
        check("example", "Widget/1 badtool/2").reason,
        "blocked_pair"
    );
    assert_eq!(
        check(
            "example",
            "Widget/1 Tool/1 codex_sdk_ts/1.0.0 codex_exec/1.0.0"
        )
        .reason,
        "conflicting_client_identity"
    );
    for v in ["| abcde", "foo|", "x|abc", "x|abcd|", "a\nb|tool"] {
        assert!(GuardConfig::from_value(&json!({"allowPairs":[v]})).is_err())
    }
}

#[test]
fn header_presence_only_and_required_conjunction() {
    let mut c =
        GuardConfig::from_value(&json!({"requireSession":true,"requireThread":true})).unwrap();
    let check = |c: &GuardConfig, session: &str| {
        eval_headers(
            &[
                hdr("user-agent", REAL_WINDOWS_DESKTOP_UA),
                hdr("X-Codex-Window-ID", "a"),
                hdr("session_id", session),
                hdr("thread-id", "b"),
            ],
            "/v1/responses",
            c,
            &DynamicRules::default(),
        )
    };
    assert!(check(&c, "").allowed);
    c.fingerprint_mode = cpr_plugin_codex_client_guard::config::FingerprintMode::Enforce;
    assert_eq!(check(&c, " ").reason, "missing_fingerprint");
    assert!(check(&c, "present").allowed);
}
#[tokio::test]
async fn observe_unknown_and_coverage_skip_catalog_and_simulation() {
    let (mut h, t) = MockHost::start(GuardConfig {
        dry_run: false,
        ..Default::default()
    })
    .await;
    h.seed();
    assert_eq!(
        h.schedule(1, Some(context("box_chat/1")), &["acct"]).await["decision"],
        "delegate"
    );
    h.observe(3, "box_chat/1", "acct", "generate").await;
    h.observe(5, "box_chat/1", "acct", "query").await;
    let (_, p) = h
        .manage(
            7,
            "api/simulate",
            json!({"userAgent":"codex_exec/0.179.0","codexHeader":true}),
        )
        .await;
    assert_eq!(p["fingerprint"], true);
    assert_eq!(p["effectiveAction"], "allowed");
    let o = h.overview(9).await;
    assert_eq!(o["insights"]["session"]["fingerprints"]["samples"], 1);
    assert_eq!(o["audit"]["totalDryRun"], 1);
    h.shutdown(t).await;
}

#[test]
fn custom_fingerprints_are_header_names_and_scoped_conjunctions() {
    use cpr_plugin_codex_client_guard::detector::fingerprint_check;
    let c = GuardConfig::from_value(
        &json!({"fingerprintMode":"enforce","requireCodexHeader":false,
        "fingerprintRules":["desktop,app_server: X-Project-* | Session-ID","desktop: x-extra"]}),
    )
    .unwrap();
    let check = |headers: &[_], category| {
        fingerprint_check(
            HeaderSignals::from_middleware_headers(headers),
            &c,
            category,
        )
    };
    assert_eq!(check(&[], "cli"), None);
    assert_eq!(check(&[hdr("session-id", "yes")], "desktop"), Some(false));
    assert_eq!(
        check(&[hdr("Session-ID", "yes"), hdr("X-EXTRA", "ok")], "desktop"),
        Some(true)
    );
    assert_eq!(
        check(&[hdr("x-project-id", " ")], "app_server"),
        Some(false)
    );
    assert_eq!(
        check(&[hdr("x-project-id", "yes")], "app_server"),
        Some(true)
    );
    assert_eq!(
        check(&[hdr("session-id-more", "yes")], "app_server"),
        Some(false)
    );
    for s in [
        "*",
        "x-*",
        "x-foo**",
        "x-foo|",
        "desktop,: foo",
        "weird: x-test",
        "x-test: foo",
        "x-foo\nx-bar",
        "x-a=token",
    ] {
        assert!(
            GuardConfig::from_value(&json!({"fingerprintRules":[s]})).is_err(),
            "{s}"
        );
    }
    for p in [
        json!({"keyScope":"include"}),
        json!({"keyScope":"exclude","clientKeyIds":["bad id"]}),
        json!({"clientKeyIds":vec!["id";257]}),
    ] {
        assert!(GuardConfig::from_value(&p).is_err())
    }
}

const KEY_A: &str = "key_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const KEY_B: &str = "key_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
#[tokio::test]
async fn scopes_match_simulator_scheduler_and_completed_samples() {
    for (scope, list) in [("include", KEY_A), ("exclude", KEY_B)] {
        let c=GuardConfig::from_value(&json!({"keyScope":scope,"clientKeyIds":[list],"dryRun":false,"observeUnknown":false,"requireCodexHeader":false,"fingerprintRules":["app_server: x-required"]})).unwrap();
        let (mut h, t) = MockHost::start(c).await;
        h.seed();
        let ctx = |s| {
            Some(request_context(vec![
                hdr("user-agent", "curl/8"),
                hdr("authorization", s),
            ]))
        };
        assert_eq!(
            h.schedule(1, ctx("Bearer local-a"), &["acct", "key"]).await,
            json!({"decision":"delegate_filtered","exclude_account_ids":["acct"]})
        );
        let calls = h.auth_calls;
        assert_eq!(
            h.schedule(3, ctx("Bearer local-b"), &["acct"]).await["decision"],
            "delegate"
        );
        assert_eq!(
            h.schedule(5, Some(context("curl/8")), &["acct"]).await["decision"],
            "delegate"
        );
        assert_eq!(h.auth_calls, calls);
        let (_, p) = h
            .manage(
                7,
                "api/simulate",
                json!({"clientKeyId":KEY_B,"userAgent":"curl/8"}),
            )
            .await;
        assert_eq!(p["effectiveAction"], "bypassed_scope");
        let (_,p)=h.manage(9,"api/simulate",json!({"clientKeyId":KEY_A,"userAgent":"codex-app-server-sdk/0.179.0","customHeaders":["X-Required"]})).await;
        assert_eq!(p["fingerprint"], true);
        assert_eq!(p["effectiveAction"], "allowed");
        h.observe_key(
            11,
            "codex-app-server/0.179.0",
            "acct",
            "generate",
            Some(KEY_A),
        )
        .await;
        h.observe_key(
            13,
            "codex-app-server-sdk/0.179.0",
            "acct",
            "generate",
            Some(KEY_B),
        )
        .await;
        h.observe_key(15, REAL_WINDOWS_DESKTOP_UA, "acct", "generate", Some(KEY_A))
            .await;
        h.observe_key(
            17,
            "codex-app-server/0.179.0",
            "key",
            "generate",
            Some(KEY_A),
        )
        .await;
        h.observe(19, "codex-app-server/0.179.0", "acct", "generate")
            .await;
        let o = h.overview(21).await;
        let s = &o["insights"]["session"];
        assert_eq!(s["totalChecked"], 2);
        assert_eq!(s["fingerprints"]["samples"], 1);
        assert_eq!(
            s["fingerprints"]["byClient"]["app_server"],
            json!([1, 0, 1])
        );
        assert_eq!(o["health"]["unresolvedKeyCount"], 2);
        let (_, k) = h.manage(23, "api/keys", json!({})).await;
        assert_eq!(
            k,
            json!({"keys":[{"id":KEY_A,"name":"Key A","enabled":true}],"nextCursor":"next"})
        );
        h.shutdown(t).await;
    }
}
#[tokio::test]
async fn old_upstream_selection_never_becomes_a_key_filter() {
    let (mut h, t) = MockHost::start(GuardConfig::default()).await;
    h.state.insert(("policy5".into(),"current".into()),(json!({"config":{"accountScope":"include","accountIds":["acct_old"],"dryRun":false},"rules":DynamicRules::default()}),2));
    let o = h.overview(1).await;
    assert_eq!(o["config"]["enabled"], false);
    assert_eq!(o["config"]["dryRun"], true);
    assert_eq!(o["config"]["clientKeyIds"], json!([]));
    assert!(
        GuardConfig::from_value(&json!({"keyScope":"include","clientKeyIds":["acct_old"]}))
            .is_err()
    );
    h.shutdown(t).await;
}
#[tokio::test]
async fn selected_shadow_skips_verification_and_catalog() {
    let c = GuardConfig::from_value(
        &json!({"keyScope":"include","clientKeyIds":[KEY_A],"observeUnknown":false}),
    )
    .unwrap();
    let (mut h, t) = MockHost::start(c).await;
    assert_eq!(
        h.schedule(
            1,
            Some(request_context(vec![
                hdr("user-agent", "curl/8"),
                hdr("authorization", "never verified")
            ])),
            &["acct"]
        )
        .await["decision"],
        "delegate"
    );
    h.observe_key(3, "curl/8", "acct", "query", Some(KEY_A))
        .await;
    assert_eq!(h.auth_calls, 0);
    assert_eq!(h.overview(5).await["audit"]["totalChecked"], 0);
    h.shutdown(t).await;
}
#[tokio::test]
async fn fingerprint_hit_review_is_not_a_potential_increment() {
    let c = GuardConfig::from_value(&json!({"fingerprintMode":"enforce"})).unwrap();
    let (mut h, t) = MockHost::start(c).await;
    h.seed();
    h.observe(1, "codex-app-server/0.179.0", "acct", "generate")
        .await;
    let s = h.overview(3).await["insights"]["session"].clone();
    assert_eq!(s["totalDryRun"], 1);
    assert_eq!(s["review"], 1);
    assert_eq!(
        s["fingerprints"]["byClient"]["app_server"],
        json!([1, 0, 0])
    );
    h.shutdown(t).await;
}

#[test]
fn all_client_switch_combinations_are_independent() {
    let clients = [
        ("allowDesktop", REAL_WINDOWS_DESKTOP_UA, "desktop"),
        ("allowCli", "codex_cli_rs/0.179.0", "cli"),
        ("allowIde", "codex_vscode/0.179.0", "ide"),
        ("allowSdk", "codex_python_sdk/0.179.0", "sdk"),
        ("allowExec", "codex_exec/0.179.0", "exec"),
        (
            "allowAppServer",
            "codex-app-server-sdk/0.179.0",
            "app_server",
        ),
        ("allowMcp", "codex_mcp_server/0.179.0", "mcp"),
        (
            "allowRemote",
            "Codex Desktop/0.179.0 (Windows; x86_64) unknown (codex_chatgpt_ios_remote; 1.2.3)",
            "remote",
        ),
    ];
    for mask in 0..256 {
        let mut c = json!({});
        for (i, (key, _, _)) in clients.iter().enumerate() {
            c[key] = json!(mask & (1 << i) != 0)
        }
        let cfg = GuardConfig::from_value(&c).unwrap();
        for (key, ua, category) in clients {
            let r = eval_headers(
                &[hdr("user-agent", ua)],
                "/v1/responses",
                &cfg,
                &DynamicRules::default(),
            );
            assert_eq!(r.category.as_str(), category, "{key}/{mask}");
            assert_eq!(r.allowed, c[key], "{key}/{mask}");
        }
    }
}

#[tokio::test]
async fn persisted_settings_agree_with_simulation_and_schedule() {
    let (mut h, t) = MockHost::start(GuardConfig::default()).await;
    h.seed();
    let cli = "codex_cli_rs/0.179.0";
    let remote = "codex_chatgpt_ios_remote";
    for (i,(patch,ua,origin,path,expected)) in [
      (json!({"enabled":false}),"tool/8","","/v1/responses","bypassed_disabled"),
      (json!({"dryRun":true}),"tool/8","","/v1/responses","dry_run"),
      (json!({"observeUnknown":true}),"tool/8","","/v1/responses","dry_run"),
      (json!({}),"tool/8","","/v1/responses","blocked"),
      (json!({"blockChatCompletions":true}),cli,"","/v1/chat/completions","blocked"),
      (json!({"blockChatCompletions":false}),cli,"","/v1/chat/completions","allowed"),
      (json!({"blockChatCompletions":true}),"tool/8","","/v1/models?client_version=0.179.0","bypassed_query"),
      (json!({"strictMode":true}),"","codex_cli_rs","/v1/responses","blocked"),
      (json!({"strictMode":true}),"",remote,"/v1/responses","blocked"),
      (json!({"strictMode":true,"allowRemoteWithoutVersion":true}),"",remote,"/v1/responses","allowed"),
      (json!({"strictMode":true,"allowRemoteWithoutVersion":true,"allowRemote":false}),"",remote,"/v1/responses","blocked"),
      (json!({"allowCli":false,"extraAllowedUaPrefixes":["codex_cli_rs/"]}),cli,"","/v1/responses","blocked"),
      (json!({"allowPairs":["vendor | tool/"]}),"tool/8","vendor","/v1/responses","allowed"),
      (json!({"allowPairs":["vendor | tool/"],"denyPairs":["other | tool/"]}),"tool/8","vendor","/v1/responses","blocked"),
      (json!({"blockedUaPrefixes":["codex_cli_rs/"],"observeUnknown":true}),cli,"","/v1/responses","blocked"),
      (json!({"minCore":"0.179.0","maxCore":"0.179.0"}),cli,"","/v1/responses","allowed"),
      (json!({"minCore":"0.180.0"}),cli,"","/v1/responses","blocked"),
      (json!({"maxCore":"0.178.0"}),cli,"","/v1/responses","blocked"),
      (json!({"fingerprintMode":"observe","requireThread":true}),cli,"","/v1/responses","allowed"),
      (json!({"fingerprintMode":"off","requireThread":true}),cli,"","/v1/responses","allowed"),
      (json!({"fingerprintMode":"enforce","requireThread":true}),cli,"","/v1/responses","blocked"),
      (json!({"fingerprintMode":"enforce","requireCodexHeader":false,"fingerprintRules":["cli: x-demo-*"]}),cli,"","/v1/responses","blocked"),
      (json!({"fingerprintMode":"enforce","requireCodexHeader":false,"fingerprintRules":["sdk: x-demo-*"]}),cli,"","/v1/responses","allowed"),
      (json!({"missingContextPolicy":"allow_and_warn"}),"","","/v1/responses","bypassed_context"),
      (json!({"missingContextPolicy":"block"}),"","","/v1/responses","blocked"),
    ].into_iter().enumerate(){
        let id=1+(i as u64)*8;
        let before=h.overview(id).await;
        let mut c=serde_json::to_value(GuardConfig{dry_run:false,observe_unknown:false,log_rejections:false,..Default::default()}).unwrap();
        c.as_object_mut().unwrap().extend(patch.as_object().unwrap().clone());
        assert_eq!(h.save(id+2,json!({"config":c,"rules":DynamicRules::default(),"expectedVersion":before["rulesVersion"]})).await,200,"{patch}");
        let (status,sim)=h.manage(id+4,"api/simulate",json!({"userAgent":ua,"originator":origin,"endpoint":path})).await;
        assert_eq!(status,200,"{sim}");
        assert_eq!(sim["effectiveAction"],expected,"{patch} {sim}");
        let mut headers=vec![];
        if !ua.is_empty(){headers.push(hdr("user-agent",ua))}
        if !origin.is_empty(){headers.push(hdr("originator",origin))}
        let mut ctx=request_context(headers);ctx.uri=path.into();
        let decision=h.schedule(id+6,Some(ctx),&["acct"]).await;
        assert_eq!(decision["decision"],if expected=="blocked"{"reject"}else{"delegate"},"{patch}");
    }
    assert_eq!(h.log_calls, 0);
    h.shutdown(t).await;
}

#[tokio::test]
async fn audit_attributes_all_key_denials_and_never_records_auth_values() {
    let (mut h, t) = MockHost::start(GuardConfig {
        dry_run: false,
        observe_unknown: false,
        ..Default::default()
    })
    .await;
    h.seed();
    let denied = Some(request_context(vec![
        hdr("user-agent", "tool/2"),
        hdr("authorization", "Bearer local-a"),
    ]));
    assert_eq!(h.schedule(1, denied, &["acct"]).await["decision"], "reject");
    h.observe_key(3, "tool/2", "acct", "generate", Some(KEY_B))
        .await;
    let o = h.overview(5).await;
    assert_eq!(o["audit"]["recent"][0]["clientKeyId"], KEY_B);
    assert_eq!(o["audit"]["recent"][1]["clientKeyId"], KEY_A);
    assert_eq!(o["auditDetails"][0]["attemptCount"], 2);
    assert_eq!(o["auditDetails"][0]["outcome"], "succeeded");
    assert_eq!(o["auditDetails"][1]["requestId"], "r1");
    assert!(!o.to_string().contains("Bearer local-a"));
    assert_eq!(
        h.schedule(7, Some(context("tool/2")), &["acct"]).await["decision"],
        "reject"
    );
    let o = h.overview(9).await;
    assert_eq!(o["audit"]["recent"][0]["clientKeyId"], "");
    assert_eq!(o["health"]["unresolvedKeyCount"], 1);
    let saved = h.state.clone();
    assert!(!format!("{saved:?}").contains("Bearer local-a"));
    h.shutdown(t).await;
    let (mut h, t) = MockHost::start(GuardConfig::default()).await;
    h.state = saved;
    let restored = h.overview(1).await;
    assert_eq!(restored["audit"], o["audit"]);
    assert_eq!(restored["auditDetails"], json!([null, null, null]));
    h.shutdown(t).await
}
