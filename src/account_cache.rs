use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use gateway_plugin_sdk::{
    call::host::{AUTH_GET_RUNTIME, AuthGetRequest, AuthRuntimeAccount},
    client::HostClient,
};
use serde::Serialize;
use tokio::sync::RwLock;

use crate::config::TARGET_PROVIDER_OPENAI;

const CACHE_TTL: Duration = Duration::from_secs(15);
const MAX_CACHE_ENTRIES: usize = 1024;
const AUTH_KIND_OAUTH: &str = "oauth";
const AUTH_KIND_API_KEY: &str = "api_key";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountClassification {
    OpenAiOAuth,
    OpenAiApiKey,
    Other,
    Unknown,
}

struct CachedAccount {
    fetched_at: Instant,
    classification: AccountClassification,
}

/// Short-TTL per-account cache backed by `host.auth.get_runtime` (binary payload RPC).
/// Never caches `Unknown` so transient host errors recover immediately.
#[derive(Default)]
pub struct AccountKindCache {
    entries: RwLock<HashMap<String, CachedAccount>>,
}

impl AccountKindCache {
    pub async fn classify(
        &self,
        host: &HostClient,
        expected_provider: &str,
        account_id: Option<&str>,
    ) -> AccountClassification {
        let Some(account_id) = account_id.filter(|id| !id.trim().is_empty()) else {
            return AccountClassification::Unknown;
        };

        {
            let guard = self.entries.read().await;
            if let Some(entry) = guard.get(account_id)
                && entry.fetched_at.elapsed() < CACHE_TTL
            {
                return entry.classification;
            }
        }

        let Some(account) = fetch_runtime_account(host, account_id).await else {
            return AccountClassification::Unknown;
        };

        // Verify identity consistency between selected account and host runtime projection.
        if account.account_id != account_id
            || !account.provider_id.eq_ignore_ascii_case(expected_provider)
        {
            return AccountClassification::Unknown;
        }

        let classification = classify_runtime_account(&account);
        if classification != AccountClassification::Unknown {
            let mut guard = self.entries.write().await;
            if guard.len() >= MAX_CACHE_ENTRIES {
                guard.retain(|_, v| v.fetched_at.elapsed() < CACHE_TTL);
                if guard.len() >= MAX_CACHE_ENTRIES {
                    guard.clear();
                }
            }
            guard.insert(
                account_id.to_owned(),
                CachedAccount {
                    fetched_at: Instant::now(),
                    classification,
                },
            );
        }

        classification
    }
}

#[must_use]
pub fn classify_runtime_account(account: &AuthRuntimeAccount) -> AccountClassification {
    if !account
        .provider_id
        .eq_ignore_ascii_case(TARGET_PROVIDER_OPENAI)
    {
        return AccountClassification::Other;
    }
    if account
        .authentication_kind
        .eq_ignore_ascii_case(AUTH_KIND_OAUTH)
    {
        AccountClassification::OpenAiOAuth
    } else if account
        .authentication_kind
        .eq_ignore_ascii_case(AUTH_KIND_API_KEY)
    {
        AccountClassification::OpenAiApiKey
    } else {
        AccountClassification::Unknown
    }
}

/// Calls `host.auth.get_runtime` strictly following CPR Runtime's binary payload protocol:
/// `params` MUST be `{}` and both request & response JSON travel in binary `payload`.
async fn fetch_runtime_account(host: &HostClient, account_id: &str) -> Option<AuthRuntimeAccount> {
    let request = AuthGetRequest {
        account_id: account_id.to_owned(),
    };
    let payload = serde_json::to_vec(&request).ok()?;
    let reply = host
        .call(AUTH_GET_RUNTIME, serde_json::json!({}), payload)
        .await
        .ok()?;
    if reply.result != serde_json::json!({}) {
        return None;
    }
    serde_json::from_slice::<AuthRuntimeAccount>(&reply.payload).ok()
}
