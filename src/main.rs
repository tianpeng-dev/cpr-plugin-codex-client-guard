//! 校验宿主握手并启动插件会话
use cpr_plugin_codex_client_guard::{PLUGIN_ID, config::GuardConfig, manifest, plugin};
use gateway_plugin_sdk::client::{PluginSession, SessionConfig, SessionError};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let session = PluginSession::accept(
        tokio::io::stdin(),
        tokio::io::stdout(),
        SessionConfig::default(),
    )
    .await?;

    let expected = manifest()?;
    if session.handshake().plugin_id != PLUGIN_ID
        || session.handshake().contributes != expected.contributes
    {
        return Err(SessionError::Handshake.into());
    }

    let config = GuardConfig::from_value(&session.handshake().configuration)
        .map_err(|_| SessionError::Handshake)?;

    session.run(plugin(config)?).await?;
    Ok(())
}
