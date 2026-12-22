use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use gateway_plugin_sdk::{
    call::host::{AUTH_LIST, AuthListRequest, AuthListResult},
    client::HostClient,
};
use tokio::sync::RwLock;

const CACHE_TTL: Duration = Duration::from_secs(60);

struct ProviderCache {
    fetched_at: Instant,
    kinds: HashMap<String, String>,
}

/// Lightweight per-provider cache mapping `account_id -> authentication_kind`
/// so `oauthOnly` checks avoid per-request host RPC overhead.
#[derive(Default)]
pub struct AccountKindCache {
    by_provider: RwLock<HashMap<String, ProviderCache>>,
}

impl AccountKindCache {
    /// Returns `Some(true)` if the account is confirmed OAuth, `Some(false)` if confirmed non-OAuth,
    /// or `None` if account metadata could not be resolved.
    pub async fn is_oauth(
        &self,
        host: &HostClient,
        provider_id: &str,
        account_id: &str,
    ) -> Option<bool> {
        let provider_key = provider_id.to_ascii_lowercase();
        {
            let guard = self.by_provider.read().await;
            if let Some(entry) = guard.get(&provider_key)
                && entry.fetched_at.elapsed() < CACHE_TTL
                && let Some(kind) = entry.kinds.get(account_id)
            {
                return Some(kind.eq_ignore_ascii_case("oauth"));
            }
        }

        let refreshed = fetch_provider_account_kinds(host, provider_id).await?;
        let is_oauth = refreshed
            .get(account_id)
            .map(|kind| kind.eq_ignore_ascii_case("oauth"));
        let mut guard = self.by_provider.write().await;
        guard.insert(
            provider_key,
            ProviderCache {
                fetched_at: Instant::now(),
                kinds: refreshed,
            },
        );
        is_oauth
    }
}

async fn fetch_provider_account_kinds(
    host: &HostClient,
    provider_id: &str,
) -> Option<HashMap<String, String>> {
    let mut map = HashMap::new();
    let mut cursor: Option<String> = None;

    for _ in 0..20 {
        let req = AuthListRequest {
            provider_id: Some(provider_id.to_owned()),
            cursor: cursor.take(),
            limit: 200,
        };
        let params = serde_json::to_value(&req).ok()?;
        let reply = host.call(AUTH_LIST, params, Vec::new()).await.ok()?;
        let page: AuthListResult = serde_json::from_value(reply.result).ok()?;
        for account in page.accounts {
            map.insert(account.account_id, account.authentication_kind);
        }
        if page.next_cursor.is_none() {
            break;
        }
        cursor = page.next_cursor;
    }

    Some(map)
}
