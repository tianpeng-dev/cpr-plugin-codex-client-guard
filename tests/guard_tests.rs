use cpr_plugin_codex_client_guard::{
    PLUGIN_ID,
    config::{DynamicRules, GuardConfig},
    detector::{ClientCategory, HeaderSignals, evaluate, parse_semver},
    manifest, plugin,
    response::build_rejection_response,
};
use serde_json::json;

#[test]
fn author_manifest_validates_and_builds_plugin() {
    let m = manifest().expect("author manifest must be valid");
    assert_eq!(m.plugin_id().expect("plugin_id"), PLUGIN_ID);
    assert_eq!(m.manifest_version, 2);
    let _composed = plugin(GuardConfig::default()).expect("plugin builder must succeed");
}

#[test]
fn config_from_value_applies_defaults_and_normalizes() {
    let cfg = GuardConfig::from_value(&json!({
        "targetProviders": [" OpenAI ", "openai", ""],
        "rejectStatus": 999,
        "rejectMessage": "   "
    }))
    .expect("config parses");
    assert_eq!(cfg.target_providers, vec!["openai".to_owned()]);
    assert_eq!(cfg.reject_status, 403);
    assert!(!cfg.reject_message.is_empty());
    assert!(cfg.matches_provider(Some("openai")));
    assert!(cfg.matches_provider(Some("OpenAI")));
    assert!(!cfg.matches_provider(Some("antigravity")));
}

#[test]
fn allows_official_codex_cli_variants() {
    let cfg = GuardConfig::default();
    let rules = DynamicRules::default();

    for ua in [
        "codex_cli_rs/0.144.1 (Mac OS 15.3.0; arm64) iTerm.app",
        "codex-cli/0.120.0",
        "codex-tui/0.145.0",
        "codex-app-server/1.2.3",
        "codex_mcp_server/0.5.0",
    ] {
        let res = evaluate(
            HeaderSignals {
                user_agent: Some(ua),
                ..Default::default()
            },
            "/v1/responses",
            &cfg,
            &rules,
        );
        assert!(res.allowed, "expected allowed for {ua}: {res:?}");
        assert_eq!(res.category, ClientCategory::Cli);
        assert!(res.version.is_some());
    }
}

#[test]
fn allows_codex_desktop_and_tui_via_desktop_and_remote() {
    let cfg = GuardConfig::default();
    let rules = DynamicRules::default();

    let desktop = evaluate(
        HeaderSignals {
            user_agent: Some("Codex Desktop/1.8.2 (macOS)"),
            originator: Some("Codex Desktop"),
            version: Some("1.8.2"),
            ..Default::default()
        },
        "/v1/responses",
        &cfg,
        &rules,
    );
    assert!(desktop.allowed);
    assert_eq!(desktop.category, ClientCategory::Desktop);
    assert_eq!(desktop.version.as_deref(), Some("1.8.2"));

    let tui_via_desktop = evaluate(
        HeaderSignals {
            user_agent: Some("Codex Desktop/0.145.0 (codex-tui; 0.145.0)"),
            originator: Some("Codex Desktop"),
            version: Some("0.145.0"),
            ..Default::default()
        },
        "/v1/responses",
        &cfg,
        &rules,
    );
    assert!(tui_via_desktop.allowed);
    assert_eq!(tui_via_desktop.category, ClientCategory::Cli);

    let remote = evaluate(
        HeaderSignals {
            originator: Some("chatgpt_remote"),
            ..Default::default()
        },
        "/v1/responses",
        &cfg,
        &rules,
    );
    assert!(remote.allowed);
    assert_eq!(remote.category, ClientCategory::Remote);
}

#[test]
fn blocks_sdk_by_default_and_allows_when_enabled() {
    let mut cfg = GuardConfig::default();
    let rules = DynamicRules::default();

    let blocked = evaluate(
        HeaderSignals {
            user_agent: Some("codex_sdk_ts/0.2.1"),
            ..Default::default()
        },
        "/v1/responses",
        &cfg,
        &rules,
    );
    assert!(!blocked.allowed);
    assert_eq!(blocked.category, ClientCategory::Sdk);
    assert_eq!(blocked.reason, "sdk_client_disabled");

    cfg.allow_sdk = true;
    let allowed = evaluate(
        HeaderSignals {
            user_agent: Some("codex_sdk_ts/0.2.1"),
            ..Default::default()
        },
        "/v1/responses",
        &cfg,
        &rules,
    );
    assert!(allowed.allowed);
}

#[test]
fn blocks_unknown_third_party_clients() {
    let cfg = GuardConfig::default();
    let rules = DynamicRules::default();

    for ua in [
        "",
        "curl/8.7.1",
        "python-requests/2.32.3",
        "OpenAI/JS 4.80.0",
        "Mozilla/5.0",
        "CherryStudio/1.2.0",
    ] {
        let res = evaluate(
            HeaderSignals {
                user_agent: (!ua.is_empty()).then_some(ua),
                ..Default::default()
            },
            "/v1/responses",
            &cfg,
            &rules,
        );
        assert!(!res.allowed, "expected blocked for {ua}");
        assert_eq!(res.reason, "unrecognized_client");
    }
}

#[test]
fn strict_mode_rejects_bare_spoofed_ua_without_semver() {
    let cfg = GuardConfig {
        strict_mode: true,
        ..Default::default()
    };
    let rules = DynamicRules::default();

    let spoof = evaluate(
        HeaderSignals {
            user_agent: Some("codex_cli_rs"),
            ..Default::default()
        },
        "/v1/responses",
        &cfg,
        &rules,
    );
    assert!(!spoof.allowed);
    assert_eq!(spoof.reason, "strict_version_required");

    let real = evaluate(
        HeaderSignals {
            user_agent: Some("codex_cli_rs/0.144.0"),
            ..Default::default()
        },
        "/v1/responses",
        &cfg,
        &rules,
    );
    assert!(real.allowed);
}

#[test]
fn blocklist_overrides_allowlist_and_official_clients() {
    let cfg = GuardConfig::default();
    let rules = DynamicRules {
        extra_allowed_ua_prefixes: vec!["MyTrustedTool/".to_owned()],
        extra_blocked_ua_prefixes: vec!["codex_cli_rs/0.1".to_owned(), "MyTrustedTool/bad".to_owned()],
    };

    let allowed_custom = evaluate(
        HeaderSignals {
            user_agent: Some("MyTrustedTool/1.0"),
            ..Default::default()
        },
        "/v1/responses",
        &cfg,
        &rules,
    );
    assert!(allowed_custom.allowed);
    assert_eq!(allowed_custom.category, ClientCategory::CustomAllowlist);

    let blocked_custom = evaluate(
        HeaderSignals {
            user_agent: Some("MyTrustedTool/bad-script"),
            ..Default::default()
        },
        "/v1/responses",
        &cfg,
        &rules,
    );
    assert!(!blocked_custom.allowed);
    assert_eq!(blocked_custom.reason, "blocked_ua_prefix");

    let blocked_cli = evaluate(
        HeaderSignals {
            user_agent: Some("codex_cli_rs/0.10.0"),
            ..Default::default()
        },
        "/v1/responses",
        &cfg,
        &rules,
    );
    assert!(!blocked_cli.allowed);
    assert_eq!(blocked_cli.reason, "blocked_ua_prefix");
}

#[test]
fn blocks_chat_completions_when_enabled() {
    let cfg = GuardConfig {
        block_chat_completions: true,
        ..Default::default()
    };
    let rules = DynamicRules::default();

    let res = evaluate(
        HeaderSignals {
            user_agent: Some("codex_cli_rs/0.144.1"),
            ..Default::default()
        },
        "/v1/chat/completions",
        &cfg,
        &rules,
    );
    assert!(!res.allowed);
    assert_eq!(res.reason, "chat_completions_blocked");
}

#[test]
fn parses_semver_correctly() {
    assert_eq!(parse_semver("0.144.1").as_deref(), Some("0.144.1"));
    assert_eq!(
        parse_semver("v1.2.3-rc.1+build").as_deref(),
        Some("1.2.3-rc.1+build")
    );
    assert_eq!(parse_semver("1.2"), None);
    assert_eq!(parse_semver("abc"), None);
}

#[test]
fn rejection_response_respects_protocol() {
    let openai = build_rejection_response("openai", 403, "Only Codex", "unrecognized_client");
    assert_eq!(openai.status, 403);
    assert_eq!(openai.protocol, "openai");

    let anthropic = build_rejection_response("anthropic", 400, "Only Codex", "unrecognized_client");
    assert_eq!(anthropic.status, 400);
    assert_eq!(anthropic.protocol, "anthropic");
}
