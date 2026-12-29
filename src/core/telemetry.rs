use chrono::{DateTime, Local};
use parking_lot::RwLock;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::config::models::ProtocolKind;

const MAX_LOG_ENTRIES: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Auth,
    Transfer,
    Warn,
    Error,
}

impl LogLevel {
    pub fn label(&self) -> &'static str {
        match self {
            LogLevel::Info => "INFO",
            LogLevel::Auth => "AUTH",
            LogLevel::Transfer => "XFER",
            LogLevel::Warn => "WARN",
            LogLevel::Error => "ERROR",
        }
    }
}

#[derive(Debug, Clone)]
pub struct LogEntry {
    pub id: u64,
    pub timestamp: DateTime<Local>,
    pub level: LogLevel,
    pub protocol: Option<ProtocolKind>,
    pub client_ip: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionStatus {
    Idle,
    Uploading,
    Downloading,
}

impl SessionStatus {
    pub fn label(&self) -> &'static str {
        match self {
            SessionStatus::Idle => "Idle",
            SessionStatus::Uploading => "Uploading",
            SessionStatus::Downloading => "Downloading",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ActiveSession {
    pub id: Uuid,
    pub profile_id: String,
    pub protocol: ProtocolKind,
    pub client_ip: IpAddr,
    pub username: String,
    pub status: SessionStatus,
    pub active_file: Option<String>,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub speed_up_bps: f64,
    pub speed_down_bps: f64,
    pub connected_at: DateTime<Local>,
    pub last_activity: Instant,
}

struct SessionRecord {
    session: ActiveSession,
    cancel: CancellationToken,
    window_start: Instant,
    window_up: u64,
    window_down: u64,
}

#[derive(Debug, Clone, Default)]
pub struct TelemetrySnapshot {
    pub sessions: Vec<ActiveSession>,
    pub total_up_mbps: f64,
    pub total_down_mbps: f64,
    pub active_connections: usize,
}

/// Central telemetry hub tracking active sessions, transfer rates, and structured audit logs.
#[derive(Clone)]
pub struct TelemetryHub {
    sessions: Arc<RwLock<HashMap<Uuid, SessionRecord>>>,
    logs: Arc<RwLock<VecDeque<LogEntry>>>,
    log_seq: Arc<AtomicU64>,
    log_tx: broadcast::Sender<LogEntry>,
    global_up_bytes: Arc<AtomicU64>,
    global_down_bytes: Arc<AtomicU64>,
    rate_state: Arc<RwLock<RateWindow>>,
}

struct RateWindow {
    last_tick: Instant,
    last_up: u64,
    last_down: u64,
    up_mbps: f64,
    down_mbps: f64,
}

impl Default for TelemetryHub {
    fn default() -> Self {
        Self::new()
    }
}

impl TelemetryHub {
    pub fn new() -> Self {
        let (log_tx, _) = broadcast::channel(512);
        Self {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            logs: Arc::new(RwLock::new(VecDeque::with_capacity(MAX_LOG_ENTRIES))),
            log_seq: Arc::new(AtomicU64::new(1)),
            log_tx,
            global_up_bytes: Arc::new(AtomicU64::new(0)),
            global_down_bytes: Arc::new(AtomicU64::new(0)),
            rate_state: Arc::new(RwLock::new(RateWindow {
                last_tick: Instant::now(),
                last_up: 0,
                last_down: 0,
                up_mbps: 0.0,
                down_mbps: 0.0,
            })),
        }
    }

    pub fn log(
        &self,
        level: LogLevel,
        protocol: Option<ProtocolKind>,
        client_ip: Option<IpAddr>,
        message: impl Into<String>,
    ) {
        let entry = LogEntry {
            id: self.log_seq.fetch_add(1, Ordering::Relaxed),
            timestamp: Local::now(),
            level,
            protocol,
            client_ip: client_ip.map(|ip| ip.to_string()),
            message: message.into(),
        };
        {
            let mut logs = self.logs.write();
            if logs.len() >= MAX_LOG_ENTRIES {
                logs.pop_front();
            }
            logs.push_back(entry.clone());
        }
        let _ = self.log_tx.send(entry);
    }

    pub fn subscribe_logs(&self) -> broadcast::Receiver<LogEntry> {
        self.log_tx.subscribe()
    }

    pub fn get_logs(&self) -> Vec<LogEntry> {
        self.logs.read().iter().cloned().collect()
    }

    pub fn clear_logs(&self) {
        self.logs.write().clear();
    }

    pub fn export_logs_csv(&self) -> String {
        let mut out = String::from("timestamp,level,protocol,client_ip,message\n");
        for e in self.logs.read().iter() {
            let ts = e.timestamp.format("%Y-%m-%d %H:%M:%S");
            let proto = e.protocol.map(|p| p.label()).unwrap_or("SYSTEM");
            let ip = e.client_ip.as_deref().unwrap_or("-");
            let escaped = e.message.replace('"', "\"\"");
            out.push_str(&format!(
                "{},{},{},{},\"{}\"\n",
                ts,
                e.level.label(),
                proto,
                ip,
                escaped
            ));
        }
        out
    }

    pub fn export_logs_text(&self) -> String {
        let mut out = String::new();
        for e in self.logs.read().iter() {
            let ts = e.timestamp.format("%Y-%m-%d %H:%M:%S");
            let proto = e.protocol.map(|p| p.label()).unwrap_or("SYSTEM");
            let ip = e.client_ip.as_deref().unwrap_or("-");
            out.push_str(&format!(
                "[{}] [{}] [{}] [{}] {}\n",
                ts,
                e.level.label(),
                proto,
                ip,
                e.message
            ));
        }
        out
    }

    pub fn register_session(
        &self,
        profile_id: String,
        protocol: ProtocolKind,
        client_ip: IpAddr,
        username: String,
        cancel: CancellationToken,
    ) -> SessionGuard {
        let id = Uuid::new_v4();
        let now = Instant::now();
        let session = ActiveSession {
            id,
            profile_id,
            protocol,
            client_ip,
            username,
            status: SessionStatus::Idle,
            active_file: None,
            bytes_up: 0,
            bytes_down: 0,
            speed_up_bps: 0.0,
            speed_down_bps: 0.0,
            connected_at: Local::now(),
            last_activity: now,
        };
        self.sessions.write().insert(
            id,
            SessionRecord {
                session,
                cancel,
                window_start: now,
                window_up: 0,
                window_down: 0,
            },
        );
        SessionGuard {
            id,
            hub: self.clone(),
        }
    }

    pub fn set_session_activity(
        &self,
        session_id: Uuid,
        status: SessionStatus,
        active_file: Option<String>,
    ) {
        if let Some(rec) = self.sessions.write().get_mut(&session_id) {
            rec.session.status = status;
            rec.session.active_file = active_file;
            rec.session.last_activity = Instant::now();
        }
    }

    pub fn add_upload_bytes(&self, session_id: Option<Uuid>, bytes: u64) {
        self.global_up_bytes.fetch_add(bytes, Ordering::Relaxed);
        if let Some(id) = session_id {
            if let Some(rec) = self.sessions.write().get_mut(&id) {
                rec.session.bytes_up += bytes;
                rec.window_up += bytes;
                rec.session.last_activity = Instant::now();
                let elapsed = rec.window_start.elapsed().as_secs_f64();
                if elapsed >= 0.5 {
                    rec.session.speed_up_bps = rec.window_up as f64 / elapsed;
                    rec.session.speed_down_bps = rec.window_down as f64 / elapsed;
                    rec.window_up = 0;
                    rec.window_down = 0;
                    rec.window_start = Instant::now();
                }
            }
        }
    }

    pub fn add_download_bytes(&self, session_id: Option<Uuid>, bytes: u64) {
        self.global_down_bytes.fetch_add(bytes, Ordering::Relaxed);
        if let Some(id) = session_id {
            if let Some(rec) = self.sessions.write().get_mut(&id) {
                rec.session.bytes_down += bytes;
                rec.window_down += bytes;
                rec.session.last_activity = Instant::now();
                let elapsed = rec.window_start.elapsed().as_secs_f64();
                if elapsed >= 0.5 {
                    rec.session.speed_up_bps = rec.window_up as f64 / elapsed;
                    rec.session.speed_down_bps = rec.window_down as f64 / elapsed;
                    rec.window_up = 0;
                    rec.window_down = 0;
                    rec.window_start = Instant::now();
                }
            }
        }
    }

    pub fn remove_session(&self, session_id: Uuid) {
        self.sessions.write().remove(&session_id);
    }

    pub fn kick_session(&self, session_id: Uuid) -> bool {
        let removed = self.sessions.write().remove(&session_id);
        if let Some(rec) = removed {
            rec.cancel.cancel();
            self.log(
                LogLevel::Warn,
                Some(rec.session.protocol),
                Some(rec.session.client_ip),
                format!(
                    "Kicked session for user '{}' ({})",
                    rec.session.username, rec.session.client_ip
                ),
            );
            true
        } else {
            false
        }
    }

    pub fn active_count_for_profile(&self, profile_id: &str) -> usize {
        self.sessions
            .read()
            .values()
            .filter(|r| r.session.profile_id == profile_id)
            .count()
    }

    pub fn snapshot(&self) -> TelemetrySnapshot {
        // Refresh global sliding window throughput
        let (up_mbps, down_mbps) = {
            let mut rate = self.rate_state.write();
            let elapsed = rate.last_tick.elapsed().as_secs_f64();
            if elapsed >= 0.5 {
                let cur_up = self.global_up_bytes.load(Ordering::Relaxed);
                let cur_down = self.global_down_bytes.load(Ordering::Relaxed);
                let d_up = cur_up.saturating_sub(rate.last_up);
                let d_down = cur_down.saturating_sub(rate.last_down);
                rate.up_mbps = (d_up as f64 / elapsed) / (1024.0 * 1024.0);
                rate.down_mbps = (d_down as f64 / elapsed) / (1024.0 * 1024.0);
                rate.last_up = cur_up;
                rate.last_down = cur_down;
                rate.last_tick = Instant::now();
            }
            (rate.up_mbps, rate.down_mbps)
        };

        // Decay stale session speeds
        let mut sessions_out = Vec::new();
        {
            let mut map = self.sessions.write();
            for rec in map.values_mut() {
                if rec.session.last_activity.elapsed() > Duration::from_secs(2) {
                    rec.session.speed_up_bps = 0.0;
                    rec.session.speed_down_bps = 0.0;
                }
                sessions_out.push(rec.session.clone());
            }
        }
        sessions_out.sort_by(|a, b| b.connected_at.cmp(&a.connected_at));
        let active_connections = sessions_out.len();

        TelemetrySnapshot {
            sessions: sessions_out,
            total_up_mbps: up_mbps,
            total_down_mbps: down_mbps,
            active_connections,
        }
    }
}

/// RAII handle that removes a session when dropped.
pub struct SessionGuard {
    pub id: Uuid,
    hub: TelemetryHub,
}

impl SessionGuard {
    pub fn set_activity(&self, status: SessionStatus, active_file: Option<String>) {
        self.hub.set_session_activity(self.id, status, active_file);
    }

    pub fn add_upload(&self, bytes: u64) {
        self.hub.add_upload_bytes(Some(self.id), bytes);
    }

    pub fn add_download(&self, bytes: u64) {
        self.hub.add_download_bytes(Some(self.id), bytes);
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.hub.remove_session(self.id);
    }
}

/// Simple async bandwidth pacer for optional per-profile MB/s throttling.
#[derive(Clone)]
pub struct BandwidthLimiter {
    bytes_per_sec: Option<f64>,
    state: Arc<tokio::sync::Mutex<Instant>>,
}

impl BandwidthLimiter {
    pub fn new(limit_mbps: Option<f64>) -> Self {
        let bytes_per_sec = limit_mbps
            .filter(|v| *v > 0.0)
            .map(|mbps| mbps * 1024.0 * 1024.0);
        Self {
            bytes_per_sec,
            state: Arc::new(tokio::sync::Mutex::new(Instant::now())),
        }
    }

    pub async fn consume(&self, bytes: usize) {
        let Some(bps) = self.bytes_per_sec else {
            return;
        };
        if bytes == 0 {
            return;
        }
        let duration = Duration::from_secs_f64(bytes as f64 / bps);
        let sleep_until = {
            let mut next_allowed = self.state.lock().await;
            let now = Instant::now();
            let base = if *next_allowed > now {
                *next_allowed
            } else {
                now
            };
            let target = base + duration;
            *next_allowed = target;
            target
        };
        let now = Instant::now();
        if sleep_until > now {
            tokio::time::sleep(sleep_until - now).await;
        }
    }
}
