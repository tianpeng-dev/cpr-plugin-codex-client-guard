use gateway_plugin_sdk::call::middleware::MiddlewareHeader;
use serde::Serialize;

use crate::config::{DynamicRules, GuardConfig, truncate_utf8};

const MAX_HEADER_LENGTH: usize = 4096;
const MAX_SANITISED_UA_BYTES: usize = 180;
const MAX_SANITISED_ORIGINATOR_BYTES: usize = 120;

const CLI_PRODUCTS: &[&str] = &[
    "codex_cli_rs",
    "codex-cli",
    "codex-tui",
    "codex-app-server",
    "codex-app-server-sdk",
    "codex_mcp_server",
];

const IDE_PRODUCTS: &[&str] = &["codex_vscode"];

const SDK_PRODUCTS: &[&str] = &["codex_exec", "codex_sdk_ts", "codex_python_sdk"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientCategory {
    Desktop,
    Cli,
    Ide,
    Sdk,
    Remote,
    CustomAllowlist,
    Unknown,
}

impl ClientCategory {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Desktop => "desktop",
            Self::Cli => "cli",
            Self::Ide => "ide",
            Self::Sdk => "sdk",
            Self::Remote => "remote",
            Self::CustomAllowlist => "custom_allowlist",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InspectionResult {
    pub allowed: bool,
    pub category: ClientCategory,
    pub client_name: Option<String>,
    pub version: Option<String>,
    pub reason: &'static str,
    pub sanitized_user_agent: String,
    pub sanitized_originator: Option<String>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct HeaderSignals<'a> {
    pub user_agent: Option<&'a str>,
    pub originator: Option<&'a str>,
    pub version: Option<&'a str>,
    pub x_client_name: Option<&'a str>,
}

impl<'a> HeaderSignals<'a> {
    #[must_use]
    pub fn from_middleware_headers(headers: &'a [MiddlewareHeader]) -> Self {
        Self {
            user_agent: first_header_str(headers, "user-agent"),
            originator: first_header_str(headers, "originator"),
            version: first_header_str(headers, "version"),
            x_client_name: first_header_str(headers, "x-client-name"),
        }
    }
}

/// Evaluate whether a request should be allowed based purely on headers & endpoint.
/// Never touches or requires the request body.
#[must_use]
pub fn evaluate(
    signals: HeaderSignals<'_>,
    endpoint: &str,
    config: &GuardConfig,
    dynamic_rules: &DynamicRules,
) -> InspectionResult {
    let sanitized_ua = sanitize_text(signals.user_agent.unwrap_or(""), MAX_SANITISED_UA_BYTES);
    let sanitized_originator = signals
        .originator
        .map(|v| sanitize_text(v, MAX_SANITISED_ORIGINATOR_BYTES))
        .filter(|v| !v.is_empty());

    // Reject oversized header values used to evade or abuse parsing.
    if [
        signals.user_agent,
        signals.originator,
        signals.version,
        signals.x_client_name,
    ]
    .into_iter()
    .flatten()
    .any(|v| v.len() > MAX_HEADER_LENGTH)
    {
        return InspectionResult {
            allowed: false,
            category: ClientCategory::Unknown,
            client_name: None,
            version: None,
            reason: "header_too_long",
            sanitized_user_agent: sanitized_ua,
            sanitized_originator,
        };
    }

    // 1. Explicit blocklist always wins.
    if let Some(ua) = signals.user_agent {
        let ua_trimmed = ua.trim();
        if matches_any_prefix(ua_trimmed, &config.blocked_ua_prefixes)
            || matches_any_prefix(ua_trimmed, &dynamic_rules.extra_blocked_ua_prefixes)
        {
            return InspectionResult {
                allowed: false,
                category: ClientCategory::Unknown,
                client_name: None,
                version: None,
                reason: "blocked_ua_prefix",
                sanitized_user_agent: sanitized_ua,
                sanitized_originator,
            };
        }
    }

    // 2. Optional Chat Completions endpoint gate.
    if config.block_chat_completions && is_chat_completions_endpoint(endpoint) {
        return InspectionResult {
            allowed: false,
            category: ClientCategory::Unknown,
            client_name: None,
            version: None,
            reason: "chat_completions_blocked",
            sanitized_user_agent: sanitized_ua,
            sanitized_originator,
        };
    }

    // 3. Custom UA prefix allowlist (static config + management page rules).
    if let Some(ua) = signals.user_agent {
        let ua_trimmed = ua.trim();
        if matches_any_prefix(ua_trimmed, &config.extra_allowed_ua_prefixes)
            || matches_any_prefix(ua_trimmed, &dynamic_rules.extra_allowed_ua_prefixes)
        {
            return InspectionResult {
                allowed: true,
                category: ClientCategory::CustomAllowlist,
                client_name: Some("custom_allowlist".to_owned()),
                version: None,
                reason: "allowed_custom_ua",
                sanitized_user_agent: sanitized_ua,
                sanitized_originator,
            };
        }
    }

    // 4. Identify official Codex client category & version.
    let detected = detect_codex_client(signals);
    let Some(client) = detected else {
        return InspectionResult {
            allowed: false,
            category: ClientCategory::Unknown,
            client_name: None,
            version: None,
            reason: "unrecognized_client",
            sanitized_user_agent: sanitized_ua,
            sanitized_originator,
        };
    };

    // 5. Category switches.
    let category_allowed = match client.category {
        ClientCategory::Desktop => config.allow_desktop,
        ClientCategory::Cli => config.allow_cli,
        ClientCategory::Ide => config.allow_ide,
        ClientCategory::Sdk => config.allow_sdk,
        ClientCategory::Remote => config.allow_remote,
        ClientCategory::CustomAllowlist => true,
        ClientCategory::Unknown => false,
    };
    if !category_allowed {
        return InspectionResult {
            allowed: false,
            category: client.category,
            client_name: Some(client.name),
            version: client.version,
            reason: category_disabled_reason(client.category),
            sanitized_user_agent: sanitized_ua,
            sanitized_originator,
        };
    }

    // 6. Strict anti-spoofing mode: require a valid SemVer version (except allowed remote clients
    //    which legitimately omit Desktop version headers).
    if config.strict_mode && client.category != ClientCategory::Remote && client.version.is_none() {
        return InspectionResult {
            allowed: false,
            category: client.category,
            client_name: Some(client.name),
            version: None,
            reason: "strict_version_required",
            sanitized_user_agent: sanitized_ua,
            sanitized_originator,
        };
    }

    InspectionResult {
        allowed: true,
        category: client.category,
        client_name: Some(client.name),
        version: client.version,
        reason: "allowed_codex_client",
        sanitized_user_agent: sanitized_ua,
        sanitized_originator,
    }
}

struct DetectedClient {
    category: ClientCategory,
    name: String,
    version: Option<String>,
}

fn detect_codex_client(signals: HeaderSignals<'_>) -> Option<DetectedClient> {
    let ua = signals.user_agent.map(str::trim).filter(|s| !s.is_empty());
    let originator = signals.originator.map(str::trim).filter(|s| !s.is_empty());
    let version_header = signals.version.map(str::trim).filter(|s| !s.is_empty());
    let x_client = signals
        .x_client_name
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // Check Desktop / Remote signals (aligned with CPR's inspect_codex_client).
    let desktop_ua_version = ua.and_then(desktop_version_from_user_agent);
    let client_hint = originator.or(x_client);
    let is_desktop_hint = client_hint.is_some_and(is_desktop_client_name);

    if desktop_ua_version.is_some() || is_desktop_hint {
        // TUI connecting through shared Codex Desktop App Server reports CLI core version in UA.
        if let Some(ua_str) = ua
            && is_codex_tui_in_desktop_ua(ua_str)
            && let Some(core_ver) = desktop_core_version(ua_str)
            && version_header.is_none_or(|h| h == core_ver)
        {
            return Some(DetectedClient {
                category: ClientCategory::Cli,
                name: "codex-tui".to_owned(),
                version: parse_semver(core_ver),
            });
        }

        // ChatGPT remote mobile/web client without Desktop version header.
        if version_header.is_none()
            && desktop_ua_version.is_none()
            && client_hint.is_some_and(is_chatgpt_remote_client)
        {
            return Some(DetectedClient {
                category: ClientCategory::Remote,
                name: client_hint.unwrap_or("chatgpt_remote").to_owned(),
                version: None,
            });
        }

        let version = version_header
            .and_then(parse_semver)
            .or_else(|| desktop_ua_version.and_then(parse_semver));
        return Some(DetectedClient {
            category: ClientCategory::Desktop,
            name: "Codex Desktop".to_owned(),
            version,
        });
    }

    // Check explicit originator / x-client-name for official core products even if UA is minimal.
    if let Some(hint) = client_hint
        && let Some((category, canonical)) = classify_product_name(hint)
    {
        let ua_ver = ua.and_then(|u| find_product_version_in_ua(u, canonical));
        let version = version_header
            .and_then(parse_semver)
            .or_else(|| ua_ver.and_then(parse_semver));
        return Some(DetectedClient {
            category,
            name: canonical.to_owned(),
            version,
        });
    }

    // Scan User-Agent product tokens (aligned with CPR CORE_CLIENT_PRODUCTS + sub2api IsCodexCLI).
    let ua_str = ua?;
    for token in ua_str.split(|c: char| {
        c.is_ascii_whitespace() || matches!(c, '(' | ')' | ';' | ',' | '[' | ']')
    }) {
        if token.is_empty() {
            continue;
        }
        let (product_name, raw_ver) = match token.split_once('/') {
            Some((name, ver)) => (name, Some(ver)),
            None => (token, None),
        };
        if let Some((category, canonical)) = classify_product_name(product_name) {
            let version = raw_ver
                .and_then(parse_semver)
                .or_else(|| version_header.and_then(parse_semver));
            return Some(DetectedClient {
                category,
                name: canonical.to_owned(),
                version,
            });
        }
    }

    None
}

fn classify_product_name(name: &str) -> Option<(ClientCategory, &'static str)> {
    for &known in CLI_PRODUCTS {
        if name.eq_ignore_ascii_case(known) {
            return Some((ClientCategory::Cli, known));
        }
    }
    for &known in IDE_PRODUCTS {
        if name.eq_ignore_ascii_case(known) {
            return Some((ClientCategory::Ide, known));
        }
    }
    for &known in SDK_PRODUCTS {
        if name.eq_ignore_ascii_case(known) {
            return Some((ClientCategory::Sdk, known));
        }
    }
    None
}

fn is_desktop_client_name(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower == "codex desktop"
        || lower == "codex-desktop"
        || lower == "codex_desktop"
        || lower.starts_with("codex desktop/")
        || is_chatgpt_remote_client(value)
}

fn is_chatgpt_remote_client(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.contains("chatgpt") && lower.contains("remote")
}

fn desktop_version_from_user_agent(ua: &str) -> Option<&str> {
    let needle = b"codex desktop";
    let bytes = ua.as_bytes();
    if bytes.len() <= needle.len() {
        return None;
    }
    let idx = bytes
        .windows(needle.len())
        .position(|window| window.eq_ignore_ascii_case(needle))?;
    let rest = ua.get(idx + needle.len()..)?;
    let rest = rest.strip_prefix('/')?;
    let ver = rest
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, '(' | ')' | ';' | ','))
        .next()
        .filter(|s| !s.is_empty())?;
    Some(ver)
}

fn desktop_core_version(ua: &str) -> Option<&str> {
    desktop_version_from_user_agent(ua)
}

fn is_codex_tui_in_desktop_ua(ua: &str) -> bool {
    let lower = ua.to_ascii_lowercase();
    lower.contains("codex-tui")
}

fn find_product_version_in_ua<'a>(ua: &'a str, product: &str) -> Option<&'a str> {
    for token in ua.split(|c: char| {
        c.is_ascii_whitespace() || matches!(c, '(' | ')' | ';' | ',' | '[' | ']')
    }) {
        if let Some((name, ver)) = token.split_once('/')
            && name.eq_ignore_ascii_case(product)
            && !ver.is_empty()
        {
            return Some(ver);
        }
    }
    None
}

/// Parse a SemVer string (`MAJOR.MINOR.PATCH[-pre][+build]`), ignoring leading `v`.
#[must_use]
pub fn parse_semver(raw: &str) -> Option<String> {
    let trimmed = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    let without_build = trimmed.split('+').next()?;
    let core = without_build.split('-').next()?;
    let mut parts = core.split('.');
    let major: u64 = parts.next()?.parse().ok()?;
    let minor: u64 = parts.next()?.parse().ok()?;
    let patch: u64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let _ = (major, minor, patch);
    Some(trimmed.to_owned())
}

fn is_chat_completions_endpoint(endpoint: &str) -> bool {
    let path = endpoint.split('?').next().unwrap_or(endpoint);
    path.eq_ignore_ascii_case("/v1/chat/completions") || path.ends_with("/chat/completions")
}

fn matches_any_prefix(ua: &str, prefixes: &[String]) -> bool {
    if ua.is_empty() || prefixes.is_empty() {
        return false;
    }
    let ua_lower = ua.to_ascii_lowercase();
    prefixes.iter().any(|prefix| {
        let p = prefix.trim().to_ascii_lowercase();
        !p.is_empty() && ua_lower.starts_with(&p)
    })
}

fn category_disabled_reason(category: ClientCategory) -> &'static str {
    match category {
        ClientCategory::Desktop => "desktop_client_disabled",
        ClientCategory::Cli => "cli_client_disabled",
        ClientCategory::Ide => "ide_client_disabled",
        ClientCategory::Sdk => "sdk_client_disabled",
        ClientCategory::Remote => "remote_client_disabled",
        ClientCategory::CustomAllowlist | ClientCategory::Unknown => "unrecognized_client",
    }
}

fn first_header_str<'a>(headers: &'a [MiddlewareHeader], target: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(target))
        .and_then(|h| std::str::from_utf8(&h.value).ok())
}

#[must_use]
pub fn sanitize_text(raw: &str, max_bytes: usize) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    truncate_utf8(&cleaned, max_bytes)
}
