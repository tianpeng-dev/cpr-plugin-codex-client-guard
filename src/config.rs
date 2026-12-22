use serde::{Deserialize, Serialize};

pub const DEFAULT_REJECT_MESSAGE: &str =
    "Only official Codex clients are allowed on this channel.";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GuardConfig {
    pub enabled: bool,
    pub dry_run: bool,
    pub target_providers: Vec<String>,
    pub oauth_only: bool,
    pub allow_desktop: bool,
    pub allow_cli: bool,
    pub allow_ide: bool,
    pub allow_sdk: bool,
    pub allow_remote: bool,
    pub strict_mode: bool,
    pub block_chat_completions: bool,
    pub allow_catalog_queries: bool,
    pub extra_allowed_ua_prefixes: Vec<String>,
    pub blocked_ua_prefixes: Vec<String>,
    pub reject_status: u16,
    pub reject_message: String,
    pub log_rejections: bool,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            dry_run: false,
            target_providers: vec!["openai".to_owned()],
            oauth_only: true,
            allow_desktop: true,
            allow_cli: true,
            allow_ide: true,
            allow_sdk: false,
            allow_remote: true,
            strict_mode: false,
            block_chat_completions: false,
            allow_catalog_queries: true,
            extra_allowed_ua_prefixes: Vec::new(),
            blocked_ua_prefixes: Vec::new(),
            reject_status: 403,
            reject_message: DEFAULT_REJECT_MESSAGE.to_owned(),
            log_rejections: true,
        }
    }
}

impl GuardConfig {
    /// Parse configuration delivered by the host during handshake, normalizing edge values.
    pub fn from_value(value: &serde_json::Value) -> Result<Self, serde_json::Error> {
        let mut config: Self = if value.is_null() {
            Self::default()
        } else {
            serde_json::from_value(value.clone())?
        };
        config.normalize();
        Ok(config)
    }

    pub fn normalize(&mut self) {
        self.target_providers = normalize_list(&self.target_providers, 16, 64, true);
        self.extra_allowed_ua_prefixes =
            normalize_list(&self.extra_allowed_ua_prefixes, 64, 128, false);
        self.blocked_ua_prefixes = normalize_list(&self.blocked_ua_prefixes, 64, 128, false);
        if self.reject_status != 400 && self.reject_status != 403 {
            self.reject_status = 403;
        }
        let trimmed = self.reject_message.trim();
        if trimmed.is_empty() {
            self.reject_message = DEFAULT_REJECT_MESSAGE.to_owned();
        } else if trimmed.len() > 512 {
            self.reject_message = truncate_utf8(trimmed, 512);
        } else if trimmed.len() != self.reject_message.len() {
            self.reject_message = trimmed.to_owned();
        }
    }

    #[must_use]
    pub fn matches_provider(&self, provider: Option<&str>) -> bool {
        if self.target_providers.is_empty() {
            return true;
        }
        let Some(provider) = provider else {
            return false;
        };
        self.target_providers
            .iter()
            .any(|target| target.eq_ignore_ascii_case(provider))
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DynamicRules {
    pub extra_allowed_ua_prefixes: Vec<String>,
    pub extra_blocked_ua_prefixes: Vec<String>,
}

impl DynamicRules {
    pub fn normalize(&mut self) {
        self.extra_allowed_ua_prefixes =
            normalize_list(&self.extra_allowed_ua_prefixes, 64, 128, false);
        self.extra_blocked_ua_prefixes =
            normalize_list(&self.extra_blocked_ua_prefixes, 64, 128, false);
    }
}

pub fn normalize_list(
    items: &[String],
    max_items: usize,
    max_len: usize,
    lowercase: bool,
) -> Vec<String> {
    let mut out = Vec::new();
    for raw in items {
        let cleaned = raw.trim();
        if cleaned.is_empty() || cleaned.chars().any(char::is_control) {
            continue;
        }
        let bounded = if cleaned.len() > max_len {
            truncate_utf8(cleaned, max_len)
        } else {
            cleaned.to_owned()
        };
        let value = if lowercase {
            bounded.to_ascii_lowercase()
        } else {
            bounded
        };
        if !out
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(&value))
        {
            out.push(value);
            if out.len() >= max_items {
                break;
            }
        }
    }
    out
}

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
