//! 校验护盾参数和客户端规则
use serde::{Deserialize, Serialize};

pub const TARGET_PROVIDER_OPENAI: &str = "openai";
pub const MAX_RULE_ITEMS: usize = 64;
pub const MAX_RULE_LENGTH: usize = 128;
pub const MIN_ALLOW_PREFIX_LENGTH: usize = 4;
pub const MIN_BLOCK_PREFIX_LENGTH: usize = 2;

const DISALLOWED_BROAD_ALLOW_PREFIXES: &[&str] = &[
    "codex", "codex ", "mozilla", "mozilla/", "http", "curl", "python", "openai",
];

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackPolicy {
    #[default]
    AllowAndWarn,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct GuardConfig {
    pub enabled: bool,
    pub dry_run: bool,
    pub missing_context_policy: FallbackPolicy,
    pub allow_desktop: bool,
    pub allow_cli: bool,
    pub allow_ide: bool,
    pub allow_sdk: bool,
    pub allow_remote: bool,
    pub strict_mode: bool,
    pub allow_remote_without_version: bool,
    pub block_chat_completions: bool,
    pub extra_allowed_ua_prefixes: Vec<String>,
    pub blocked_ua_prefixes: Vec<String>,
    pub log_rejections: bool,
    // ---- Legacy v0.1.0 keys: accepted for upgrade compatibility, ignored at runtime. ----
    #[serde(rename = "targetProviders", skip_serializing)]
    pub legacy_target_providers: Option<serde_json::Value>,
    #[serde(rename = "allowCatalogQueries", skip_serializing)]
    pub legacy_allow_catalog_queries: Option<serde_json::Value>,
    #[serde(rename = "rejectStatus", skip_serializing)]
    pub legacy_reject_status: Option<serde_json::Value>,
    #[serde(rename = "rejectMessage", skip_serializing)]
    pub legacy_reject_message: Option<serde_json::Value>,
    #[serde(rename = "oauthOnly", skip_serializing)]
    pub legacy_oauth_only: Option<serde_json::Value>,
    #[serde(rename = "unknownAccountPolicy", skip_serializing)]
    pub legacy_unknown_account_policy: Option<serde_json::Value>,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            dry_run: true,
            missing_context_policy: FallbackPolicy::AllowAndWarn,
            allow_desktop: true,
            allow_cli: true,
            allow_ide: true,
            allow_sdk: false,
            allow_remote: true,
            strict_mode: false,
            allow_remote_without_version: false,
            block_chat_completions: false,
            extra_allowed_ua_prefixes: Vec::new(),
            blocked_ua_prefixes: Vec::new(),
            log_rejections: true,
            legacy_target_providers: None,
            legacy_allow_catalog_queries: None,
            legacy_reject_status: None,
            legacy_reject_message: None,
            legacy_oauth_only: None,
            legacy_unknown_account_policy: None,
        }
    }
}

impl GuardConfig {
    /// Parse and validate configuration delivered by the host during handshake.
    pub fn from_value(value: &serde_json::Value) -> Result<Self, String> {
        let config: Self = if value.is_null() {
            Self::default()
        } else {
            serde_json::from_value(value.clone())
                .map_err(|err| format!("invalid plugin configuration: {err}"))?
        };
        config.validated()
    }
    pub fn validated(self) -> Result<Self, String> {
        let mut config = self;
        config.extra_allowed_ua_prefixes =
            validate_allow_prefixes(&config.extra_allowed_ua_prefixes)?;
        config.blocked_ua_prefixes = validate_block_prefixes(&config.blocked_ua_prefixes)?;
        Ok(config)
    }

    #[must_use]
    pub fn is_protected_provider(provider: Option<&str>) -> bool {
        provider.is_some_and(|p| p.eq_ignore_ascii_case(TARGET_PROVIDER_OPENAI))
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DynamicRules {
    pub extra_allowed_ua_prefixes: Vec<String>,
    pub extra_blocked_ua_prefixes: Vec<String>,
}

impl DynamicRules {
    pub fn validate_and_dedup(self) -> Result<Self, String> {
        Ok(Self {
            extra_allowed_ua_prefixes: validate_allow_prefixes(&self.extra_allowed_ua_prefixes)?,
            extra_blocked_ua_prefixes: validate_block_prefixes(&self.extra_blocked_ua_prefixes)?,
        })
    }
}

pub fn validate_allow_prefixes(items: &[String]) -> Result<Vec<String>, String> {
    validate_prefix_list(items, MIN_ALLOW_PREFIX_LENGTH, true)
}

pub fn validate_block_prefixes(items: &[String]) -> Result<Vec<String>, String> {
    validate_prefix_list(items, MIN_BLOCK_PREFIX_LENGTH, false)
}

fn validate_prefix_list(
    items: &[String],
    min_len: usize,
    reject_broad_allow: bool,
) -> Result<Vec<String>, String> {
    if items.len() > MAX_RULE_ITEMS {
        return Err(format!("规则数量超过上限（最多 {MAX_RULE_ITEMS} 条）"));
    }
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    for raw in items {
        // Check the raw value first so trailing CR/LF or other control bytes are never trimmed away.
        if raw.chars().any(char::is_control) {
            return Err("规则前缀不能包含控制字符".to_owned());
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("规则前缀不能为空白".to_owned());
        }
        if trimmed.len() < min_len {
            return Err(format!(
                "规则前缀「{trimmed}」过短，至少需要 {min_len} 个字节"
            ));
        }
        if trimmed.len() > MAX_RULE_LENGTH {
            return Err(format!(
                "单条规则前缀超过最大长度（最多 {MAX_RULE_LENGTH} 字节）"
            ));
        }
        if reject_broad_allow {
            let lower = trimmed.to_ascii_lowercase();
            if DISALLOWED_BROAD_ALLOW_PREFIXES.contains(&lower.as_str()) {
                return Err(format!(
                    "白名单前缀「{trimmed}」过于宽泛，请填写更具体的产品前缀（例如 Codex Desktop/）"
                ));
            }
        }
        if !out
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(trimmed))
        {
            out.push(trimmed.to_owned());
        }
    }
    Ok(out)
}

#[must_use]
pub fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input[..end].to_owned()
}
