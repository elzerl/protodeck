pub mod ftp;
pub mod sftp;
pub mod webdav;

use anyhow::Result;
use async_trait::async_trait;
use std::path::PathBuf;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

use crate::config::models::{ServerProfile, UserAccount};
use crate::core::auth::SecurityGuard;
use crate::core::telemetry::TelemetryHub;

#[derive(Clone)]
pub struct ServerContext {
    pub profile: ServerProfile,
    pub users: Arc<Vec<UserAccount>>,
    pub security: SecurityGuard,
    pub telemetry: TelemetryHub,
    pub data_dir: PathBuf,
    pub cancel: CancellationToken,
}

#[async_trait]
pub trait ServerInstance: Send + Sync {
    async fn run(&self, ctx: ServerContext) -> Result<()>;
}
