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
        middleware::{
            HANDLE_METHOD, MiddlewareBodyFraming, MiddlewareBodyHandle, MiddlewareHeader,
            MiddlewareMount, MiddlewareNextRequest, MiddlewareNextResponse, MiddlewareRequestBody,
            MiddlewareRequestHead, MiddlewareTransport, NEXT_METHOD,
        },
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
    assert_eq!(parsed.version.to_string(), "0.1.1");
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

    // SDK disabled by default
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
    next_calls: usize,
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
                next_calls: 0,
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
        let head = (method == HANDLE_METHOD)
            .then(|| serde_json::from_value::<MiddlewareRequestHead>(params.clone()).unwrap());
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
                        resource_stream: method == HANDLE_METHOD,
                        resource_scope_id: format!("scope-{id}"),
                        request_id: head.as_ref().map(|h| h.request_id.clone()),
                        attempt_id: head.as_ref().map(|_| format!("att-{id}")),
                        account_id: head.and_then(|h| h.account_id),
                        credential_revision: None,
                    },
                    params,
                },
                payload,
            },
        )
        .await
        .unwrap();

        if method == HANDLE_METHOD {
            write_frame(
                &mut self.writer,
                &Frame::control(Message::Credit {
                    id,
                    bytes: 65536,
                    frames: 8,
                }),
            )
            .await
            .unwrap();
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            let mut initial = None;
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
                        if method != HANDLE_METHOD || matches!(frame.message, Message::Error { .. })
                        {
                            return frame;
                        }
                        assert!(initial.replace(frame).is_none());
                    }
                    Message::End {
                        id: stream_id,
                        error: None,
                    } => {
                        assert_eq!(stream_id, id);
                        return initial.expect("end without result");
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
            NEXT_METHOD => {
                self.next_calls += 1;
                let next_req: MiddlewareNextRequest = serde_json::from_value(params)
                    .expect("host.middleware.next params must be valid");
                assert_eq!(
                    next_req.body,
                    MiddlewareRequestBody::Preserve,
                    "plugin must preserve body without reading or modifying it"
                );
                assert!(payload.is_empty());
                let reply = MiddlewareNextResponse {
                    response: format!("resp-{cb_id}"),
                    metadata: None,
                    protocol: "openai_responses".to_owned(),
                    status: 200,
                    headers: Vec::new(),
                    body: Some(MiddlewareBodyHandle {
                        handle: format!("body-{cb_id}"),
                        framing: MiddlewareBodyFraming::JsonDocument,
                    }),
                };
                write_frame(
                    &mut self.writer,
                    &Frame {
                        message: Message::Result {
                            id: cb_id,
                            result: serde_json::to_value(reply).unwrap(),
                        },
                        payload: Vec::new(),
                    },
                )
                .await
                .unwrap();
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

fn attempt_head(
    provider: Option<&str>,
    account_id: Option<&str>,
    operation: &str,
    endpoint: &str,
    transport: MiddlewareTransport,
) -> MiddlewareRequestHead {
    MiddlewareRequestHead {
        body_omitted: true,
        settings_sources: json!({}),
        settings: Value::Null,
        request_id: "req-1".to_owned(),
        client_key_id: "ck_test".to_owned(),
        account_group_ids: vec!["grp-1".to_owned()],
        mount: MiddlewareMount::Attempt,
        attempt_index: Some(1),
        operation: operation.to_owned(),
        protocol: "openai_responses".to_owned(),
        endpoint: endpoint.to_owned(),
        transport,
        provider: provider.map(str::to_owned),
        model: Some("gpt-5.4".to_owned()),
        account_id: account_id.map(str::to_owned),
        // Intentionally empty, matching real CPR attempt-stage host behavior!
        headers: Vec::new(),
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
async fn integration_attempt_reads_request_context_headers_and_enforces_oauth_only() {
    let (mut host, task) = MockHost::start(GuardConfig::default()).await;
    host.accounts.insert(
        "acct-oauth".to_owned(),
        sample_runtime_account("acct-oauth", "openai", "oauth"),
    );
    host.accounts.insert(
        "acct-apikey".to_owned(),
        sample_runtime_account("acct-apikey", "openai", "api_key"),
    );

    // 1. Real Windows Codex Desktop UA in RequestContext + EMPTY MiddlewareRequestHead.headers -> ALLOWED
    let frame = host
        .call(
            1,
            HANDLE_METHOD,
            Stage::Attempt,
            Some(request_context(vec![hdr(
                "user-agent",
                REAL_WINDOWS_DESKTOP_UA,
            )])),
            serde_json::to_value(attempt_head(
                Some("openai"),
                Some("acct-oauth"),
                "generate",
                "/v1/responses",
                MiddlewareTransport::HttpSse,
            ))
            .unwrap(),
            Vec::new(),
        )
        .await;
    assert!(matches!(frame.message, Message::Result { id: 1, .. }));
    assert_eq!(host.next_calls, 1);
    assert_eq!(host.auth_calls, 1);

    // 2. Non-Codex client (`curl/8.7.1`) on OpenAI OAuth -> native ErrorCode::Rejected (HTTP 403), NO next call!
    //    Each attempt rechecks the selected authentication kind.
    let frame = host
        .call(
            3,
            HANDLE_METHOD,
            Stage::Attempt,
            Some(request_context(vec![hdr("user-agent", "curl/8.7.1")])),
            serde_json::to_value(attempt_head(
                Some("openai"),
                Some("acct-oauth"),
                "generate",
                "/v1/responses",
                MiddlewareTransport::HttpJson,
            ))
            .unwrap(),
            Vec::new(),
        )
        .await;
    match frame.message {
        Message::Error { id: 3, error } => {
            assert_eq!(error.code, ErrorCode::Rejected);
            assert!(error.message.contains("unrecognized_client"));
        }
        other => panic!("expected ErrorCode::Rejected, got {other:?}"),
    }
    assert_eq!(host.next_calls, 1, "blocked request must NOT invoke next");
    assert_eq!(host.auth_calls, 2);
    assert_eq!(host.log_calls, 1);

    // 3. Non-Codex client (`curl/8.7.1`) on OpenAI API Key account -> ALLOWED unconditionally.
    let frame = host
        .call(
            5,
            HANDLE_METHOD,
            Stage::Attempt,
            Some(request_context(vec![hdr("user-agent", "curl/8.7.1")])),
            serde_json::to_value(attempt_head(
                Some("openai"),
                Some("acct-apikey"),
                "generate",
                "/v1/responses",
                MiddlewareTransport::HttpJson,
            ))
            .unwrap(),
            Vec::new(),
        )
        .await;
    assert!(matches!(frame.message, Message::Result { id: 5, .. }));
    assert_eq!(host.next_calls, 2);
    assert_eq!(host.auth_calls, 3);

    // 4. Non-OpenAI provider (`antigravity`) -> skipped completely without calling AUTH_GET_RUNTIME!
    let frame = host
        .call(
            7,
            HANDLE_METHOD,
            Stage::Attempt,
            Some(request_context(vec![hdr("user-agent", "curl/8.7.1")])),
            serde_json::to_value(attempt_head(
                Some("antigravity"),
                Some("acct-other"),
                "generate",
                "/v1/messages",
                MiddlewareTransport::HttpSse,
            ))
            .unwrap(),
            Vec::new(),
        )
        .await;
    assert!(matches!(frame.message, Message::Result { id: 7, .. }));
    assert_eq!(host.next_calls, 3);
    assert_eq!(host.auth_calls, 3);

    // 5. Read-only `query` operation -> unconditionally bypassed!
    let frame = host
        .call(
            9,
            HANDLE_METHOD,
            Stage::Attempt,
            Some(request_context(vec![hdr("user-agent", "curl/8.7.1")])),
            serde_json::to_value(attempt_head(
                Some("openai"),
                Some("acct-oauth"),
                "query",
                "/v1/models",
                MiddlewareTransport::HttpJson,
            ))
            .unwrap(),
            Vec::new(),
        )
        .await;
    assert!(matches!(frame.message, Message::Result { id: 9, .. }));
    assert_eq!(host.next_calls, 4);

    host.shutdown(task).await;
}

#[tokio::test]
async fn integration_unknown_account_and_missing_context_policies() {
    let cfg = GuardConfig {
        missing_context_policy: FallbackPolicy::Block,
        ..GuardConfig::default()
    };
    let (mut host, task) = MockHost::start(cfg).await;
    host.fail_auth_lookup = true;

    // 1. Auth lookup failure with AllowAndWarn -> allowed + health counter incremented
    let frame = host
        .call(
            1,
            HANDLE_METHOD,
            Stage::Attempt,
            Some(request_context(vec![hdr("user-agent", "curl/8.7.1")])),
            serde_json::to_value(attempt_head(
                Some("openai"),
                Some("acct-missing"),
                "generate",
                "/v1/responses",
                MiddlewareTransport::HttpJson,
            ))
            .unwrap(),
            Vec::new(),
        )
        .await;
    assert!(matches!(frame.message, Message::Result { id: 1, .. }));
    assert_eq!(host.next_calls, 1);

    // 2. Now auth lookup succeeds, but RequestContext is missing on external HTTP -> Block
    host.fail_auth_lookup = false;
    host.accounts.insert(
        "acct-oauth".to_owned(),
        sample_runtime_account("acct-oauth", "openai", "oauth"),
    );
    let frame = host
        .call(
            3,
            HANDLE_METHOD,
            Stage::Attempt,
            None,
            serde_json::to_value(attempt_head(
                Some("openai"),
                Some("acct-oauth"),
                "generate",
                "/v1/responses",
                MiddlewareTransport::HttpJson,
            ))
            .unwrap(),
            Vec::new(),
        )
        .await;
    assert!(matches!(
        frame.message,
        Message::Error { id: 3, ref error } if error.code == ErrorCode::Rejected
    ));
    assert_eq!(host.next_calls, 1);

    // 3. Internal transport with no RequestContext -> always allowed
    let frame = host
        .call(
            5,
            HANDLE_METHOD,
            Stage::Attempt,
            None,
            serde_json::to_value(attempt_head(
                Some("openai"),
                Some("acct-oauth"),
                "generate",
                "/v1/responses",
                MiddlewareTransport::Internal,
            ))
            .unwrap(),
            Vec::new(),
        )
        .await;
    assert!(matches!(frame.message, Message::Result { id: 5, .. }));
    assert_eq!(host.next_calls, 2);

    host.shutdown(task).await;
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

    async fn attempt(&mut self, id: u64, ua: &str, transport: MiddlewareTransport) -> Message {
        self.call(
            id,
            HANDLE_METHOD,
            Stage::Attempt,
            Some(request_context(vec![hdr("user-agent", ua)])),
            serde_json::to_value(attempt_head(
                Some("openai"),
                Some("acct"),
                "generate",
                "/v1/responses",
                transport,
            ))
            .unwrap(),
            vec![],
        )
        .await
        .message
    }
}

#[tokio::test]
async fn upgrade_recovers_legacy_rules_and_adds_only_unpersisted_counts() {
    let cfg = GuardConfig::from_value(&json!({"targetProviders":[],"rejectStatus":400,"rejectMessage":"old","allowCatalogQueries":false,"oauthOnly":false})).unwrap();
    let (mut host, task) = MockHost::start(cfg).await;
    host.accounts.insert(
        "acct".into(),
        sample_runtime_account("acct", "openai", "oauth"),
    );
    host.state.insert(("guard".into(),"rules".into()),(json!({"kind":"rules","extraAllowedUaPrefixes":["Custom/"],"extraBlockedUaPrefixes":[]}),7));
    host.state.insert(("guard".into(),"audit".into()),(json!({"kind":"audit","totalChecked":100,"totalAllowed":90,"totalBlocked":8,"totalDryRun":2,"recent":[]}),12));
    assert!(matches!(
        host.attempt(1, "Custom/1.2", MiddlewareTransport::HttpSse)
            .await,
        Message::Result { .. }
    ));
    assert_eq!(
        host.state[&("audit".into(), "current".into())].0["totalChecked"],
        101
    );
    assert!(
        matches!(host.attempt(3,"curl/8",MiddlewareTransport::WebSocket).await,Message::Error{error,..} if error.code==ErrorCode::Rejected)
    );
    let state = host.overview(5).await;
    assert_eq!(state["audit"]["totalChecked"], 102);
    assert_eq!(state["audit"]["totalAllowed"], 91);
    assert_eq!(state["audit"]["totalBlocked"], 9);
    assert!(state["rulesVersion"].is_null());
    assert_eq!(host.overview(7).await["audit"], state["audit"]);
    host.accounts.insert(
        "acct".into(),
        sample_runtime_account("acct", "openai", "api_key"),
    );
    assert!(matches!(
        host.attempt(9, "curl/8", MiddlewareTransport::HttpJson)
            .await,
        Message::Result { .. }
    ));
    assert_eq!(host.auth_calls, 3);
    host.shutdown(task).await;
}

#[tokio::test]
async fn disabled_and_shadow_mode_pass_through_once() {
    for enabled in [false, true] {
        let (mut host, task) = MockHost::start(GuardConfig {
            enabled,
            dry_run: true,
            ..Default::default()
        })
        .await;
        host.accounts.insert(
            "acct".into(),
            sample_runtime_account("acct", "openai", "oauth"),
        );
        assert!(matches!(
            host.attempt(1, "curl/8", MiddlewareTransport::WebSocket)
                .await,
            Message::Result { .. }
        ));
        assert_eq!(host.next_calls, 1);
        assert_eq!(host.auth_calls, usize::from(enabled));
        assert_eq!(
            host.overview(3).await["audit"]["totalDryRun"],
            u64::from(enabled)
        );
        host.shutdown(task).await;
    }
}
