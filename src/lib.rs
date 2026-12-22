//! 组合账号调度、完成观察和管理页面，不注册中间件
pub mod account_cache;
pub mod config;
pub mod detector;
mod insights;
pub mod management;
pub mod policy;
pub mod state_store;

use crate::{config::GuardConfig, policy::Guard, state_store::GuardStore};
use gateway_plugin_sdk::{
    Manifest, ManifestError,
    client::{AuthorError, ComposedPlugin, PluginBuilder, methods},
};
use std::sync::Arc;

pub const PLUGIN_ID: &str = "tianpeng.codex-client-guard";
pub const AUTHOR_MANIFEST_JSON: &[u8] = include_bytes!("../plugin.json");
pub fn manifest() -> Result<Manifest, ManifestError> {
    Manifest::from_author_slice(AUTHOR_MANIFEST_JSON)
}

pub fn plugin(config: GuardConfig) -> Result<ComposedPlugin, AuthorError> {
    let guard = Arc::new(Guard {
        initial: config,
        store: GuardStore::default(),
    });
    let scheduler = guard.clone();
    let observer = guard.clone();
    PluginBuilder::from_json(AUTHOR_MANIFEST_JSON)?
        .on(methods::SCHEDULE_ACCOUNT, move |call| {
            let guard = scheduler.clone();
            async move { guard.schedule(call).await }
        })?
        .on(methods::OBSERVE, move |call| {
            let guard = observer.clone();
            async move { guard.observe(call).await }
        })?
        .management(management::registration(), move |call| {
            let guard = guard.clone();
            async move { management::handle(&guard.initial, &guard.store, call).await }
        })?
        .build()
}
