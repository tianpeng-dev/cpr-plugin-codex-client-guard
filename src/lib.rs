pub mod account_cache;
pub mod config;
pub mod detector;
pub mod management;
pub mod middleware;
pub mod response;
pub mod state_store;

use std::sync::Arc;

use gateway_plugin_sdk::{
    Manifest, ManifestError,
    client::{AuthorError, ComposedPlugin, PluginBuilder, RequestCall},
};

use crate::{account_cache::AccountKindCache, config::GuardConfig, state_store::GuardStore};

pub const PLUGIN_ID: &str = "tianpeng.codex-client-guard";
pub const AUTHOR_MANIFEST_JSON: &[u8] = include_bytes!("../plugin.json");

pub fn manifest() -> Result<Manifest, ManifestError> {
    Manifest::from_author_slice(AUTHOR_MANIFEST_JSON)
}

pub fn plugin(config: GuardConfig) -> Result<ComposedPlugin, AuthorError> {
    let config = Arc::new(config);
    let store = GuardStore::default();
    let accounts = Arc::new(AccountKindCache::default());

    let mw_config = Arc::clone(&config);
    let mw_store = store.clone();
    let mw_accounts = Arc::clone(&accounts);

    let mgmt_config = Arc::clone(&config);
    let mgmt_store = store;

    PluginBuilder::from_json(AUTHOR_MANIFEST_JSON)?
        .middleware(move |call: RequestCall| {
            let config = Arc::clone(&mw_config);
            let store = mw_store.clone();
            let accounts = Arc::clone(&mw_accounts);
            async move { middleware::handle_attempt(&config, &store, &accounts, call).await }
        })?
        .management(management::registration(), move |call| {
            let config = Arc::clone(&mgmt_config);
            let store = mgmt_store.clone();
            async move { management::handle(&config, &store, call).await }
        })?
        .build()
}
