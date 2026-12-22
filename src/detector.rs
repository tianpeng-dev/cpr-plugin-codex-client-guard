use gateway_plugin_sdk::call::middleware::MiddlewareHeader;
use semver::Version;
use serde::Serialize;

use crate::config::{DynamicRules, GuardConfig, truncate_utf8};

const MAX_HEADER_LENGTH: usize = 4096;
const MAX_VERSION_LENGTH: usize = 64;
const MAX_SANITISED_UA_BYTES: usize = 180;
const MAX_SANITISED_ORIGINATOR_BYTES: usize = 120;

const CLI_PRODUCTS: &[&str] = &["codex_cli_rs", "codex-cli", "codex-tui"];

const IDE_PRODUCTS: &[&str] = &["codex_vscode", "codex_vscode_copilot"];

const SDK_PRODUCTS: &[&str] = &["codex_sdk_ts", "codex_python_sdk"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientCategory {
    Desktop,
    Cli,
    Ide,
    Sdk,
    Exec,
    AppServer,
    Mcp,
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
            Self::Exec => "exec",
            Self::Mcp => "mcp",
            Self::AppServer => "app_server",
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

impl InspectionResult {
    fn reject(
        category: ClientCategory,
        client_name: Option<String>,
        version: Option<String>,
        reason: &'static str,
        sanitized_user_agent: String,
        sanitized_originator: Option<String>,
    ) -> Self {
        Self {
            allowed: false,
            category,
            client_name,
            version,
            reason,
            sanitized_user_agent,
            sanitized_originator,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderExtractionError {
    TooLong,
    InvalidEncoding,
    DuplicateConflicting,
}

#[derive(Clone, Copy, Default)]
pub struct HeaderSignals<'a> {
    pub headers: &'a [MiddlewareHeader],
    pub user_agent: Option<&'a str>,
    pub originator: Option<&'a str>,
    pub version: Option<&'a str>,
    pub x_client_name: Option<&'a str>,
    pub fingerprint: Fingerprint,
    pub extraction_error: Option<HeaderExtractionError>,
}

impl<'a> HeaderSignals<'a> {
    /// Extract client identification signals strictly from raw entry headers.
    /// Checks raw byte length BEFORE string allocation/sanitization.
    #[must_use]
    pub fn from_middleware_headers(headers: &'a [MiddlewareHeader]) -> Self {
        let mut signals = Self {
            headers,
            ..Default::default()
        };
        for h in headers {
            if h.value.is_empty()
                || h.value.len() > MAX_HEADER_LENGTH
                || h.value.iter().all(u8::is_ascii_whitespace)
            {
                continue;
            }
            let name = h.name.to_ascii_lowercase();
            signals.fingerprint.codex |= name.starts_with("x-codex-") && name.len() > 8;
            signals.fingerprint.session |= matches!(name.as_str(), "session-id" | "session_id");
            signals.fingerprint.thread |= matches!(name.as_str(), "thread-id" | "thread_id");
        }
        for (target, slot) in [
            ("user-agent", &mut signals.user_agent),
            ("originator", &mut signals.originator),
            ("version", &mut signals.version),
            ("x-client-name", &mut signals.x_client_name),
        ] {
            match extract_single_header(headers, target) {
                Ok(val) => *slot = val,
                Err(err) => {
                    if signals.extraction_error.is_none() {
                        signals.extraction_error = Some(err);
                    }
                }
            }
        }
        signals
    }
}

fn extract_single_header<'a>(
    headers: &'a [MiddlewareHeader],
    target: &str,
) -> Result<Option<&'a str>, HeaderExtractionError> {
    let mut found: Option<&'a str> = None;
    for header in headers {
        if !header.name.eq_ignore_ascii_case(target) {
            continue;
        }
        if header.value.len() > MAX_HEADER_LENGTH {
            return Err(HeaderExtractionError::TooLong);
        }
        let value = std::str::from_utf8(&header.value)
            .map_err(|_| HeaderExtractionError::InvalidEncoding)?;
        if value.bytes().any(|b| b.is_ascii_control()) {
            return Err(HeaderExtractionError::InvalidEncoding);
        }
        let trimmed = value.trim();
        if let Some(prev) = found {
            if !prev.eq_ignore_ascii_case(trimmed) {
                return Err(HeaderExtractionError::DuplicateConflicting);
            }
        } else if !trimmed.is_empty() {
            found = Some(trimmed);
        }
    }
    Ok(found)
}

#[derive(Clone, Copy, Default, Debug, Serialize)]
pub struct Fingerprint {
    pub codex: bool,
    pub session: bool,
    pub thread: bool,
}
impl Fingerprint {
    pub fn matches(self, c: &GuardConfig) -> bool {
        (!c.require_codex_header || self.codex)
            && (!c.require_session || self.session)
            && (!c.require_thread || self.thread)
    }
}
/// None means this client has no applicable requirement. Never persist header values.
pub fn fingerprint_check(
    signals: HeaderSignals<'_>,
    c: &GuardConfig,
    category: &str,
) -> Option<bool> {
    if c.fingerprint_mode == crate::config::FingerprintMode::Off {
        return None;
    }
    let mut applies = c.require_session || c.require_thread || c.require_codex_header;
    if !signals.fingerprint.matches(c) {
        return Some(false);
    }
    for rule in &c.fingerprint_rules {
        let mut patterns = rule.as_str();
        if let Some((targets, rest)) = rule.split_once(':') {
            if !targets.split(',').any(|t| t.trim() == category) {
                continue;
            }
            patterns = rest;
        }
        applies = true;
        if !patterns.split('|').map(str::trim).any(|pattern| {
            signals.headers.iter().any(|h| {
                let matched = match pattern.strip_suffix('*') {
                    Some(prefix) => h
                        .name
                        .get(..prefix.len())
                        .is_some_and(|s| s.eq_ignore_ascii_case(prefix)),
                    None => h.name.eq_ignore_ascii_case(pattern),
                };
                matched
                    && h.value.len() <= MAX_HEADER_LENGTH
                    && !h.value.iter().all(u8::is_ascii_whitespace)
            })
        }) {
            return Some(false);
        }
    }
    applies.then_some(true)
}
pub fn engine_version(ua: &str) -> Option<Version> {
    let (name, rest) = ua.trim().split_once('/')?;
    if !name.eq_ignore_ascii_case("Codex Desktop") && classify_product_name(name).is_none() {
        return None;
    }
    let mut v = Version::parse(rest.split([' ', '(']).next()?).ok()?;
    v.pre = semver::Prerelease::EMPTY;
    v.build = semver::BuildMetadata::EMPTY;
    Some(v)
}
fn pair_match(signals: HeaderSignals<'_>, rules: &[String], allow: bool) -> bool {
    if rules.is_empty() {
        return false;
    }
    let ua = signals.user_agent.unwrap_or_default().to_ascii_lowercase();
    rules.iter().any(|rule| {
        let mut parts = rule.split('|').map(str::trim);
        let want = parts.next().unwrap_or_default();
        let matched = !want.is_empty()
            && signals
                .originator
                .is_some_and(|s| s.eq_ignore_ascii_case(want));
        let mut markers = parts.map(|s| !s.is_empty() && ua.contains(&s.to_ascii_lowercase()));
        if allow {
            matched && markers.clone().next().is_some() && markers.all(|x| x)
        } else {
            matched || markers.any(|x| x)
        }
    })
}
pub fn evaluate(
    signals: HeaderSignals<'_>,
    endpoint: &str,
    config: &GuardConfig,
    dynamic_rules: &DynamicRules,
) -> InspectionResult {
    let mut r = identify(signals, endpoint, config, dynamic_rules);
    if !r.allowed {
        return r;
    }
    if r.category != ClientCategory::CustomAllowlist
        && (!config.min_core.is_empty() || !config.max_core.is_empty())
    {
        let core = signals.user_agent.and_then(engine_version);
        let why = match core {
            None => Some("core_version_missing"),
            Some(v) if Version::parse(&config.min_core).is_ok_and(|min| v < min) => {
                Some("core_too_old")
            }
            Some(v) if Version::parse(&config.max_core).is_ok_and(|max| v > max) => {
                Some("core_too_new")
            }
            _ => None,
        };
        if let Some(why) = why {
            r.allowed = false;
            r.reason = why;
            return r;
        }
    }
    if config.fingerprint_mode == crate::config::FingerprintMode::Enforce
        && fingerprint_check(signals, config, r.category.as_str()) == Some(false)
    {
        r.allowed = false;
        r.reason = "missing_fingerprint";
    }
    r
}

/// Evaluate whether a request should be allowed based purely on headers & endpoint.
/// Never touches or requires the request body.
#[must_use]
fn identify(
    signals: HeaderSignals<'_>,
    endpoint: &str,
    config: &GuardConfig,
    dynamic_rules: &DynamicRules,
) -> InspectionResult {
    // 0. Raw length check before any allocation/sanitization.
    if matches!(
        signals.extraction_error,
        Some(HeaderExtractionError::TooLong)
    ) || [
        signals.user_agent,
        signals.originator,
        signals.version,
        signals.x_client_name,
    ]
    .into_iter()
    .flatten()
    .any(|v| v.len() > MAX_HEADER_LENGTH)
    {
        return InspectionResult::reject(
            ClientCategory::Unknown,
            None,
            None,
            "header_too_long",
            String::new(),
            None,
        );
    }

    let sanitized_ua = sanitize_text(signals.user_agent.unwrap_or(""), MAX_SANITISED_UA_BYTES);
    let sanitized_originator = signals
        .originator
        .map(|v| sanitize_text(v, MAX_SANITISED_ORIGINATOR_BYTES))
        .filter(|v| !v.is_empty());

    match signals.extraction_error {
        Some(HeaderExtractionError::InvalidEncoding) => {
            return InspectionResult::reject(
                ClientCategory::Unknown,
                None,
                None,
                "invalid_header_encoding",
                sanitized_ua,
                sanitized_originator,
            );
        }
        Some(HeaderExtractionError::DuplicateConflicting) => {
            return InspectionResult::reject(
                ClientCategory::Unknown,
                None,
                None,
                "conflicting_client_identity",
                sanitized_ua,
                sanitized_originator,
            );
        }
        Some(HeaderExtractionError::TooLong) | None => {}
    }

    if pair_match(signals, &config.deny_pairs, false) {
        return InspectionResult::reject(
            ClientCategory::Unknown,
            None,
            None,
            "blocked_pair",
            sanitized_ua,
            sanitized_originator,
        );
    }
    // 1. Explicit blocklist always wins.
    if let Some(ua) = signals.user_agent {
        let ua_trimmed = ua.trim();
        if matches_any_prefix(ua_trimmed, &config.blocked_ua_prefixes)
            || matches_any_prefix(ua_trimmed, &dynamic_rules.extra_blocked_ua_prefixes)
        {
            return InspectionResult::reject(
                ClientCategory::Unknown,
                None,
                None,
                "blocked_ua_prefix",
                sanitized_ua,
                sanitized_originator,
            );
        }
    }

    // 2. Optional Chat Completions endpoint gate.
    if config.block_chat_completions && is_chat_completions_endpoint(endpoint) {
        return InspectionResult::reject(
            ClientCategory::Unknown,
            None,
            None,
            "chat_completions_blocked",
            sanitized_ua,
            sanitized_originator,
        );
    }

    // 4. Identify official Codex client aligned with CPR v3.68.0-rc.4 `auth.rs`,
    //    checking cross-signal identity consistency.
    let client = match detect_codex_client(signals) {
        DetectionOutcome::Identified(client) => client,
        DetectionOutcome::Conflicting => {
            return InspectionResult::reject(
                ClientCategory::Unknown,
                None,
                None,
                "conflicting_client_identity",
                sanitized_ua,
                sanitized_originator,
            );
        }
        DetectionOutcome::Unknown => {
            // 3. Custom UA prefix allowlist (static config + management page dynamic rules).
            if let Some(ua) = signals.user_agent {
                let ua_trimmed = ua.trim();
                if pair_match(signals, &config.allow_pairs, true)
                    || matches_any_prefix(ua_trimmed, &config.extra_allowed_ua_prefixes)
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

            return InspectionResult::reject(
                ClientCategory::Unknown,
                None,
                None,
                "unrecognized_client",
                sanitized_ua,
                sanitized_originator,
            );
        }
    };

    // 5. Category switches.
    let category_allowed = match client.category {
        ClientCategory::Desktop => config.allow_desktop,
        ClientCategory::Cli => config.allow_cli,
        ClientCategory::Ide => config.allow_ide,
        ClientCategory::Exec => config.allow_exec,
        ClientCategory::Mcp => config.allow_mcp,
        ClientCategory::AppServer => config.allow_app_server,
        ClientCategory::Sdk => config.allow_sdk,
        ClientCategory::Remote => config.allow_remote,
        ClientCategory::CustomAllowlist => true,
        ClientCategory::Unknown => false,
    };
    if !category_allowed {
        return InspectionResult::reject(
            client.category,
            Some(client.name),
            client.version,
            category_disabled_reason(client.category),
            sanitized_ua,
            sanitized_originator,
        );
    }

    // 6. Strict feature mode: require a valid SemVer version (Remote exemption is opt-in).
    let version_required = config.strict_mode
        && (client.category != ClientCategory::Remote || !config.allow_remote_without_version);
    if version_required && client.version.is_none() {
        return InspectionResult::reject(
            client.category,
            Some(client.name),
            None,
            "strict_version_required",
            sanitized_ua,
            sanitized_originator,
        );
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

enum DetectionOutcome {
    Identified(DetectedClient),
    Conflicting,
    Unknown,
}

fn detect_codex_client(signals: HeaderSignals<'_>) -> DetectionOutcome {
    let ua = signals.user_agent.map(str::trim).filter(|s| !s.is_empty());
    let originator = signals.originator.map(str::trim).filter(|s| !s.is_empty());
    let version_header = signals.version.map(str::trim).filter(|s| !s.is_empty());
    let x_client = signals
        .x_client_name
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // First classify each explicit client hint independently to catch cross-header conflicts.
    let orig_cat = originator.and_then(classify_hint_category);
    let xclient_cat = x_client.and_then(classify_hint_category);
    if let (Some(a), Some(b)) = (orig_cat, xclient_cat)
        && a != b
    {
        return DetectionOutcome::Conflicting;
    }
    let hint_cat = orig_cat.or(xclient_cat);
    let hint_raw = if orig_cat.is_some() {
        originator
    } else {
        x_client
    };

    // Check if UA independently identifies a non-Desktop core product (CLI / IDE / SDK).
    let Ok(ua_core) = ua.map_or(Ok(None), detect_core_product_from_ua) else {
        return DetectionOutcome::Conflicting;
    };
    let ua_has_desktop = ua.is_some_and(|u| {
        u.eq_ignore_ascii_case("Codex Desktop")
            || u.split_once('/')
                .is_some_and(|(name, _)| name.eq_ignore_ascii_case("Codex Desktop"))
            || contains_ascii_case_insensitive(u, "(Codex Desktop;")
    });

    // Desktop family check (mirrors CPR `gateway-api/src/data_plane/auth.rs:208-246`).
    let is_desktop_family = (matches!(hint_cat, Some(ClientCategory::Desktop))
        && !matches!(ua_core, Some((ClientCategory::Desktop, _, _))))
        || ua_has_desktop;
    if is_desktop_family {
        let trailing = ua.and_then(user_agent_trailing_client);
        let trailing_is_tui =
            trailing.is_some_and(|(client, _)| client.eq_ignore_ascii_case("codex-tui"));
        let trailing_is_remote =
            trailing.is_some_and(|(client, _)| is_chatgpt_remote_client(client));
        let desktop_app_ver = ua.and_then(desktop_version_from_user_agent);

        if desktop_app_ver.is_some() && (trailing_is_tui || trailing_is_remote) {
            return DetectionOutcome::Conflicting;
        }
        if trailing_is_tui && matches!(hint_cat, Some(ClientCategory::Remote)) {
            return DetectionOutcome::Conflicting;
        }

        // Conflict check: e.g. `originator: Codex Desktop` paired with `User-Agent: codex_sdk_ts/0.2.1`
        // (without Codex Desktop in UA, i.e. not TUI-over-Desktop App Server).
        if !ua_has_desktop && ua_core.is_some() {
            return DetectionOutcome::Conflicting;
        }

        // Conflict check: a Desktop UA may only embed another official product token in the
        // shared App Server form `(codex-tui; <ver>)`; any SDK / IDE / other CLI token is forged.
        if ua_has_desktop
            && let Some((core_cat, _, _)) = &ua_core
            && !(trailing_is_tui && *core_cat == ClientCategory::Cli)
        {
            return DetectionOutcome::Conflicting;
        }

        // Conflict check: explicit hints must agree with the Desktop-family shape.
        match hint_cat {
            None | Some(ClientCategory::Desktop) => {}
            Some(ClientCategory::Cli) if trailing_is_tui => {}
            Some(ClientCategory::Remote) if trailing_is_remote || desktop_app_ver.is_none() => {}
            Some(_) => return DetectionOutcome::Conflicting,
        }
        if desktop_app_ver.is_none()
            && let Some(ua_str) = ua
            && let Some((trailing_client, trailing_ver)) = user_agent_trailing_client(ua_str)
        {
            // 1. TUI connecting via shared Codex Desktop App Server:
            //    `Codex Desktop/0.179.0 (...) unknown (codex-tui; 0.179.0)`
            if trailing_client.eq_ignore_ascii_case("codex-tui")
                && let Some(core_ver) = desktop_core_version(ua_str)
                && version_header.is_none_or(|v| v == core_ver)
            {
                return DetectionOutcome::Identified(DetectedClient {
                    category: ClientCategory::Cli,
                    name: "codex-tui".to_owned(),
                    version: parse_semver(core_ver),
                });
            }

            if trailing_is_tui {
                return DetectionOutcome::Conflicting;
            }

            // 2. Official ChatGPT Remote client over Desktop App Server:
            //    `Codex Desktop/0.179.0 (...) unknown (codex_chatgpt_ios_remote; 1.2.3)`
            if is_chatgpt_remote_client(trailing_client) {
                let version = version_header
                    .and_then(parse_semver)
                    .or_else(|| parse_semver(trailing_ver));
                return DetectionOutcome::Identified(DetectedClient {
                    category: ClientCategory::Remote,
                    name: trailing_client.to_owned(),
                    version,
                });
            }
        }

        // Explicit remote hint without Desktop app version marker.
        if desktop_app_ver.is_none() && matches!(hint_cat, Some(ClientCategory::Remote)) {
            return DetectionOutcome::Identified(DetectedClient {
                category: ClientCategory::Remote,
                name: hint_raw.unwrap_or("codex_chatgpt_remote").to_owned(),
                version: version_header.and_then(parse_semver),
            });
        }

        // Standard Codex Desktop:
        // e.g. `Codex Desktop/0.179.0 (Windows 10.0.26300; x86_64) unknown (Codex Desktop; 26.1215.61830)`
        let version = match version_header {
            Some(v) => parse_semver(v),
            None => desktop_app_ver.and_then(parse_semver),
        };
        return DetectionOutcome::Identified(DetectedClient {
            category: ClientCategory::Desktop,
            name: "Codex Desktop".to_owned(),
            version,
        });
    }

    // Remote client identified directly via originator / x-client-name.
    if matches!(hint_cat, Some(ClientCategory::Remote)) {
        if let Some((core_cat, _, _)) = &ua_core
            && *core_cat != ClientCategory::Remote
        {
            return DetectionOutcome::Conflicting;
        }
        return DetectionOutcome::Identified(DetectedClient {
            category: ClientCategory::Remote,
            name: hint_raw.unwrap_or("codex_chatgpt_remote").to_owned(),
            version: version_header.and_then(parse_semver),
        });
    }

    // Core client detection via UA & hint, ensuring no cross-category conflict.
    match (ua_core, hint_cat) {
        (Some((ua_cat, ua_name, ua_ver)), hint) => {
            if hint.is_some_and(|h| ua_cat != h) {
                return DetectionOutcome::Conflicting;
            }
            let version = ua_ver.or_else(|| version_header.and_then(parse_semver));
            DetectionOutcome::Identified(DetectedClient {
                category: ua_cat,
                name: ua_name.to_owned(),
                version,
            })
        }
        (None, Some(hc)) => {
            let name = hint_raw
                .and_then(|h| classify_product_name(h).map(|(_, n)| n))
                .unwrap_or(hint_raw.unwrap_or("codex"));
            DetectionOutcome::Identified(DetectedClient {
                category: hc,
                name: name.to_owned(),
                version: version_header.and_then(parse_semver),
            })
        }
        (None, None) => DetectionOutcome::Unknown,
    }
}

type CoreProduct = (ClientCategory, &'static str, Option<String>);

fn detect_core_product_from_ua(ua: &str) -> Result<Option<CoreProduct>, ()> {
    let mut matched: Option<CoreProduct> = None;
    for token in ua
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, '(' | ')' | ';' | ',' | '[' | ']'))
    {
        if token.is_empty() {
            continue;
        }
        let (product_name, raw_ver) = match token.split_once('/') {
            Some((name, ver)) => (name, Some(ver)),
            None => (token, None),
        };
        if let Some((category, canonical)) = classify_product_name(product_name) {
            let ver = raw_ver.and_then(parse_semver);
            match &matched {
                None => matched = Some((category, canonical, ver)),
                // Multiple official products of different categories in one UA can only be
                // a forged or concatenated identity; never let one hide behind another.
                Some((prev_cat, _, _)) if *prev_cat != category => return Err(()),
                _ => {}
            }
        }
    }
    Ok(matched)
}

fn classify_hint_category(value: &str) -> Option<ClientCategory> {
    let trimmed = value.trim();
    if trimmed.eq_ignore_ascii_case("Codex Desktop")
        || trimmed.eq_ignore_ascii_case("codex-desktop")
        || trimmed.eq_ignore_ascii_case("codex_desktop")
    {
        return Some(ClientCategory::Desktop);
    }
    if is_chatgpt_remote_client(trimmed) {
        return Some(ClientCategory::Remote);
    }
    let name = trimmed
        .split_once('/')
        .map_or(trimmed, |(product, _)| product);
    classify_product_name(name).map(|(cat, _)| cat)
}

fn classify_product_name(name: &str) -> Option<(ClientCategory, &'static str)> {
    {
        let known = "codex_exec";
        if name.eq_ignore_ascii_case(known) {
            return Some((ClientCategory::Exec, known));
        }
    }
    {
        let known = "codex_mcp_server";
        if name.eq_ignore_ascii_case(known) {
            return Some((ClientCategory::Mcp, known));
        }
    }
    for known in ["codex-app-server", "codex-app-server-sdk"] {
        if name.eq_ignore_ascii_case(known) {
            return Some((ClientCategory::AppServer, known));
        }
    }
    for known in ["codex_app", "codex_chatgpt_desktop", "codex_atlas"] {
        if name.eq_ignore_ascii_case(known) {
            return Some((ClientCategory::Desktop, known));
        }
    }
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

/// Aligned with CPR `auth.rs`: `codex_chatgpt_<platform>_remote` (non-empty platform).
#[must_use]
pub fn is_chatgpt_remote_client(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower
        .strip_prefix("codex_chatgpt_")
        .and_then(|rest| rest.strip_suffix("_remote"))
        .is_some_and(|platform| {
            !platform.is_empty()
                && platform
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        })
}

/// Aligned with CPR `auth.rs`: extract Desktop app version after `Codex Desktop;`.
/// Example: `Codex Desktop/0.179.0 (Windows 10.0.26300; x86_64) unknown (Codex Desktop; 26.1215.61830)`
/// -> `Some("26.1215.61830")`.
#[must_use]
pub fn desktop_version_from_user_agent(user_agent: &str) -> Option<&str> {
    let marker = "Codex Desktop;";
    let start = find_ascii_case_insensitive(user_agent, marker)? + marker.len();
    user_agent
        .get(start..)?
        .trim_start()
        .split([')', ' ', ';', ','])
        .next()
}

/// Aligned with CPR `auth.rs`: extract Codex Core version after `Codex Desktop/`.
/// Example: `Codex Desktop/0.179.0 (Windows ...)` -> `Some("0.179.0")`.
#[must_use]
pub fn desktop_core_version(user_agent: &str) -> Option<&str> {
    let (product, rest) = user_agent.split_once('/')?;
    let (version, _) = rest.split_once(' ')?;
    product
        .eq_ignore_ascii_case("Codex Desktop")
        .then_some(version)
}

/// Aligned with CPR `auth.rs`: parse trailing ` (<client>; <version>)` in User-Agent.
fn user_agent_trailing_client(user_agent: &str) -> Option<(&str, &str)> {
    let (_, suffix) = user_agent.strip_suffix(')')?.rsplit_once(" (")?;
    let (name, version) = suffix.split_once("; ")?;
    let valid_token = |value: &str| {
        !value.is_empty()
            && !value.contains(['(', ')', ';'])
            && !value.bytes().any(|b| b.is_ascii_whitespace())
    };
    (valid_token(name) && valid_token(version)).then_some((name, version))
}

/// Strict SemVer parser aligned with CPR `CodexClientVersion::parse`.
#[must_use]
pub fn parse_semver(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_VERSION_LENGTH
        || trimmed.bytes().any(|b| b.is_ascii_control())
    {
        return None;
    }
    let version = Version::parse(trimmed).ok()?;
    Some(version.to_string())
}

fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    find_ascii_case_insensitive(haystack, needle).is_some()
}

fn find_ascii_case_insensitive(haystack: &str, needle: &str) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .as_bytes()
        .windows(needle.len())
        .position(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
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
        ClientCategory::Exec => "exec_client_disabled",
        ClientCategory::Mcp => "mcp_client_disabled",
        ClientCategory::AppServer => "app_server_client_disabled",
        ClientCategory::Sdk => "sdk_client_disabled",
        ClientCategory::Remote => "remote_client_disabled",
        ClientCategory::CustomAllowlist | ClientCategory::Unknown => "unrecognized_client",
    }
}

#[must_use]
pub fn sanitize_text(raw: &str, max_bytes: usize) -> String {
    let bounded = truncate_utf8(raw.trim(), max_bytes.saturating_mul(2));
    let cleaned: String = bounded
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    truncate_utf8(&cleaned, max_bytes)
}
