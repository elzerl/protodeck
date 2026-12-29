pub mod ftp;
pub mod sftp;
pub mod webdav;

use anyhow::Result;
use async_trait::async_trait;
use parking_lot::Mutex;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::oneshot;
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
    pub ready_tx: Arc<Mutex<Option<oneshot::Sender<std::result::Result<(), String>>>>>,
}

impl ServerContext {
    pub fn signal_ready(&self, res: std::result::Result<(), String>) {
        if let Some(tx) = self.ready_tx.lock().take() {
            let _ = tx.send(res);
        }
    }
}

#[async_trait]
pub trait ServerInstance: Send + Sync {
    async fn run(&self, ctx: ServerContext) -> Result<()>;
}
