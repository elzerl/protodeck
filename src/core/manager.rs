use anyhow::{anyhow, Result};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{watch, Mutex};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::config::models::{ProtocolKind, ServerProfile, UserAccount};
use crate::core::auth::SecurityGuard;
use crate::core::telemetry::{LogLevel, TelemetryHub};
use crate::network::interfaces::check_port_available;
use crate::servers::ftp::FtpServer;
use crate::servers::sftp::SftpServer;
use crate::servers::webdav::WebDavServer;
use crate::servers::{ServerContext, ServerInstance};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileRunState {
    Stopped,
    Starting,
    Running,
    Error(String),
}

impl ProfileRunState {
    pub fn is_running(&self) -> bool {
        matches!(self, ProfileRunState::Running | ProfileRunState::Starting)
    }
}

struct RunningInstance {
    cancel: CancellationToken,
    handle: JoinHandle<()>,
}

/// Async orchestrator managing lifecycle (Start/Stop/Restart) of all protocol server profiles.
#[derive(Clone)]
pub struct ServerManager {
    inner: Arc<Mutex<HashMap<String, RunningInstance>>>,
    status_tx: Arc<watch::Sender<HashMap<String, ProfileRunState>>>,
    status_rx: watch::Receiver<HashMap<String, ProfileRunState>>,
    security: SecurityGuard,
    telemetry: TelemetryHub,
    data_dir: PathBuf,
}

impl ServerManager {
    pub fn new(security: SecurityGuard, telemetry: TelemetryHub, data_dir: PathBuf) -> Self {
        let (status_tx, status_rx) = watch::channel(HashMap::new());
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
            status_tx: Arc::new(status_tx),
            status_rx,
            security,
            telemetry,
            data_dir,
        }
    }

    pub fn subscribe_status(&self) -> watch::Receiver<HashMap<String, ProfileRunState>> {
        self.status_rx.clone()
    }

    pub fn current_statuses(&self) -> HashMap<String, ProfileRunState> {
        self.status_rx.borrow().clone()
    }

    fn set_status(&self, profile_id: &str, state: ProfileRunState) {
        self.status_tx.send_modify(|map| {
            map.insert(profile_id.to_string(), state);
        });
    }

    pub async fn start_profile(
        &self,
        profile: ServerProfile,
        users: Vec<UserAccount>,
    ) -> Result<()> {
        let profile_id = profile.id.clone();

        // Check if already running
        {
            let map = self.inner.lock().await;
            if map.contains_key(&profile_id) {
                return Ok(());
            }
        }

        // Port conflict pre-check
        let check = check_port_available(&profile.bind_ip, profile.port);
        if !check.available {
            let suggestion = check
                .suggested_port
                .map(|p| format!(" (Suggested free port: {})", p))
                .unwrap_or_default();
            let err_msg = format!("{}{}", check.message, suggestion);
            self.set_status(&profile_id, ProfileRunState::Error(err_msg.clone()));
            self.telemetry.log(
                LogLevel::Error,
                Some(profile.protocol),
                None,
                format!("Cannot start '{}': {}", profile.name, err_msg),
            );
            return Err(anyhow!(err_msg));
        }

        self.set_status(&profile_id, ProfileRunState::Starting);
        let cancel = CancellationToken::new();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<std::result::Result<(), String>>();
        let ready_tx_arc = Arc::new(parking_lot::Mutex::new(Some(ready_tx)));

        let ctx = ServerContext {
            profile: profile.clone(),
            users: Arc::new(users),
            security: self.security.clone(),
            telemetry: self.telemetry.clone(),
            data_dir: self.data_dir.clone(),
            cancel: cancel.clone(),
            ready_tx: ready_tx_arc.clone(),
        };

        let server: Box<dyn ServerInstance> = match profile.protocol {
            ProtocolKind::WebDav => Box::new(WebDavServer),
            ProtocolKind::Sftp => Box::new(SftpServer),
            ProtocolKind::Ftp => Box::new(FtpServer),
        };

        let status_tx = self.status_tx.clone();
        let inner_ref = self.inner.clone();
        let telemetry = self.telemetry.clone();
        let pid_task = profile_id.clone();
        let proto = profile.protocol;
        let pname = profile.name.clone();

        let handle = tokio::spawn(async move {
            let ready_fallback = ctx.ready_tx.clone();
            let res = server.run(ctx).await;
            {
                let mut map = inner_ref.lock().await;
                map.remove(&pid_task);
            }
            match res {
                Ok(()) => {
                    if let Some(tx) = ready_fallback.lock().take() {
                        let _ = tx.send(Err("Server stopped before becoming ready".to_string()));
                    }
                    status_tx.send_modify(|m| {
                        m.insert(pid_task.clone(), ProfileRunState::Stopped);
                    });
                }
                Err(err) => {
                    let msg = err.to_string();
                    if let Some(tx) = ready_fallback.lock().take() {
                        let _ = tx.send(Err(msg.clone()));
                    }
                    telemetry.log(
                        LogLevel::Error,
                        Some(proto),
                        None,
                        format!("Server '{}' error: {}", pname, msg),
                    );
                    status_tx.send_modify(|m| {
                        m.insert(pid_task.clone(), ProfileRunState::Error(msg));
                    });
                }
            }
        });

        // Wait until the server actually binds its TCP port before marking it Running.
        match tokio::time::timeout(std::time::Duration::from_secs(3), ready_rx).await {
            Ok(Ok(Ok(()))) => {
                self.set_status(&profile_id, ProfileRunState::Running);
                self.inner
                    .lock()
                    .await
                    .insert(profile_id, RunningInstance { cancel, handle });
                Ok(())
            }
            Ok(Ok(Err(msg))) => {
                cancel.cancel();
                self.set_status(&profile_id, ProfileRunState::Error(msg.clone()));
                Err(anyhow!(msg))
            }
            Ok(Err(_)) => {
                let msg = "Server exited before completing startup bind".to_string();
                self.set_status(&profile_id, ProfileRunState::Error(msg.clone()));
                Err(anyhow!(msg))
            }
            Err(_) => {
                cancel.cancel();
                let msg = "Timeout waiting for server port bind (>3s)".to_string();
                self.set_status(&profile_id, ProfileRunState::Error(msg.clone()));
                Err(anyhow!(msg))
            }
        }
    }

    pub async fn stop_profile(&self, profile_id: &str) {
        let running = {
            let mut map = self.inner.lock().await;
            map.remove(profile_id)
        };
        if let Some(inst) = running {
            inst.cancel.cancel();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), inst.handle).await;
        }
        self.set_status(profile_id, ProfileRunState::Stopped);
    }

    pub async fn restart_profile(
        &self,
        profile: ServerProfile,
        users: Vec<UserAccount>,
    ) -> Result<()> {
        self.stop_profile(&profile.id).await;
        self.start_profile(profile, users).await
    }

    pub async fn start_all(&self, profiles: Vec<ServerProfile>, users: Vec<UserAccount>) {
        for p in profiles {
            let _ = self.start_profile(p, users.clone()).await;
        }
    }

    pub async fn stop_all(&self) {
        let instances: Vec<(String, RunningInstance)> = {
            let mut map = self.inner.lock().await;
            map.drain().collect()
        };
        for (id, inst) in instances {
            inst.cancel.cancel();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), inst.handle).await;
            self.set_status(&id, ProfileRunState::Stopped);
        }
    }
}
