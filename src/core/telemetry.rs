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
const SPEED_HISTORY_LEN: usize = 60;
const RECENT_CLIENT_TTL_SECS: u64 = 300;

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

#[derive(Debug, Clone)]
pub struct RecentClientActivity {
    pub client_ip: IpAddr,
    pub protocol: ProtocolKind,
    pub username: String,
    pub last_seen: DateTime<Local>,
    pub last_instant: Instant,
    pub requests: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub last_status: SessionStatus,
    pub last_file: Option<String>,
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
    pub recent_clients: Vec<RecentClientActivity>,
    pub total_up_mbps: f64,
    pub total_down_mbps: f64,
    pub total_up_bytes: u64,
    pub total_down_bytes: u64,
    pub active_connections: usize,
    pub speed_history: Vec<(f32, f32)>,
}

type ClientKey = (IpAddr, ProtocolKind, String);

/// Central telemetry hub tracking active sessions, recent clients, throughput history, and audit logs.
#[derive(Clone)]
pub struct TelemetryHub {
    sessions: Arc<RwLock<HashMap<Uuid, SessionRecord>>>,
    recent_clients: Arc<RwLock<HashMap<ClientKey, RecentClientActivity>>>,
    logs: Arc<RwLock<VecDeque<LogEntry>>>,
    log_seq: Arc<AtomicU64>,
    log_retention_minutes: Arc<AtomicU64>,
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
    history: VecDeque<(f32, f32)>,
}

impl Default for TelemetryHub {
    fn default() -> Self {
        Self::new()
    }
}

impl TelemetryHub {
    pub fn new() -> Self {
        let (log_tx, _) = broadcast::channel(512);
        let mut history = VecDeque::with_capacity(SPEED_HISTORY_LEN);
        for _ in 0..SPEED_HISTORY_LEN {
            history.push_back((0.0, 0.0));
        }
        Self {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            recent_clients: Arc::new(RwLock::new(HashMap::new())),
            logs: Arc::new(RwLock::new(VecDeque::with_capacity(MAX_LOG_ENTRIES))),
            log_seq: Arc::new(AtomicU64::new(1)),
            log_retention_minutes: Arc::new(AtomicU64::new(60)),
            log_tx,
            global_up_bytes: Arc::new(AtomicU64::new(0)),
            global_down_bytes: Arc::new(AtomicU64::new(0)),
            rate_state: Arc::new(RwLock::new(RateWindow {
                last_tick: Instant::now(),
                last_up: 0,
                last_down: 0,
                up_mbps: 0.0,
                down_mbps: 0.0,
                history,
            })),
        }
    }

    pub fn set_log_retention_minutes(&self, minutes: u64) {
        self.log_retention_minutes.store(minutes, Ordering::Relaxed);
        self.prune_expired_logs();
    }

    pub fn log_retention_minutes(&self) -> u64 {
        self.log_retention_minutes.load(Ordering::Relaxed)
    }

    /// Removes log entries older than `log_retention_minutes` (when > 0). Returns count removed.
    pub fn prune_expired_logs(&self) -> usize {
        let mins = self.log_retention_minutes.load(Ordering::Relaxed);
        if mins == 0 {
            return 0;
        }
        let cutoff = Local::now() - chrono::Duration::minutes(mins as i64);
        let mut logs = self.logs.write();
        let before = logs.len();
        while let Some(front) = logs.front() {
            if front.timestamp < cutoff {
                logs.pop_front();
            } else {
                break;
            }
        }
        before.saturating_sub(logs.len())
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
        self.prune_expired_logs();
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

    pub fn clear_recent_clients(&self) {
        self.recent_clients.write().clear();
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
        let now_local = Local::now();

        {
            let mut recent = self.recent_clients.write();
            let key = (client_ip, protocol, username.clone());
            let entry = recent.entry(key).or_insert_with(|| RecentClientActivity {
                client_ip,
                protocol,
                username: username.clone(),
                last_seen: now_local,
                last_instant: now,
                requests: 0,
                bytes_up: 0,
                bytes_down: 0,
                last_status: SessionStatus::Idle,
                last_file: None,
            });
            entry.last_seen = now_local;
            entry.last_instant = now;
            entry.requests += 1;
        }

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
            connected_at: now_local,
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
        let client_key = {
            let mut sessions = self.sessions.write();
            if let Some(rec) = sessions.get_mut(&session_id) {
                rec.session.status = status;
                rec.session.active_file = active_file.clone();
                rec.session.last_activity = Instant::now();
                Some((
                    rec.session.client_ip,
                    rec.session.protocol,
                    rec.session.username.clone(),
                ))
            } else {
                None
            }
        };

        if let Some(key) = client_key {
            let mut recent = self.recent_clients.write();
            if let Some(rc) = recent.get_mut(&key) {
                rc.last_status = status;
                rc.last_seen = Local::now();
                rc.last_instant = Instant::now();
                if active_file.is_some() {
                    rc.last_file = active_file;
                }
            }
        }
    }

    pub fn add_upload_bytes(&self, session_id: Option<Uuid>, bytes: u64) {
        self.global_up_bytes.fetch_add(bytes, Ordering::Relaxed);
        if let Some(id) = session_id {
            let client_key = {
                let mut sessions = self.sessions.write();
                if let Some(rec) = sessions.get_mut(&id) {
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
                    Some((
                        rec.session.client_ip,
                        rec.session.protocol,
                        rec.session.username.clone(),
                    ))
                } else {
                    None
                }
            };
            if let Some(key) = client_key {
                if let Some(rc) = self.recent_clients.write().get_mut(&key) {
                    rc.bytes_up += bytes;
                    rc.last_seen = Local::now();
                    rc.last_instant = Instant::now();
                }
            }
        }
    }

    pub fn add_download_bytes(&self, session_id: Option<Uuid>, bytes: u64) {
        self.global_down_bytes.fetch_add(bytes, Ordering::Relaxed);
        if let Some(id) = session_id {
            let client_key = {
                let mut sessions = self.sessions.write();
                if let Some(rec) = sessions.get_mut(&id) {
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
                    Some((
                        rec.session.client_ip,
                        rec.session.protocol,
                        rec.session.username.clone(),
                    ))
                } else {
                    None
                }
            };
            if let Some(key) = client_key {
                if let Some(rc) = self.recent_clients.write().get_mut(&key) {
                    rc.bytes_down += bytes;
                    rc.last_seen = Local::now();
                    rc.last_instant = Instant::now();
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

    pub fn kick_all_sessions(&self) -> usize {
        let ids: Vec<Uuid> = self.sessions.read().keys().copied().collect();
        let mut kicked = 0usize;
        for id in ids {
            if self.kick_session(id) {
                kicked += 1;
            }
        }
        kicked
    }

    pub fn active_count_for_profile(&self, profile_id: &str) -> usize {
        self.sessions
            .read()
            .values()
            .filter(|r| r.session.profile_id == profile_id)
            .count()
    }

    pub fn snapshot(&self) -> TelemetrySnapshot {
        let total_up_bytes = self.global_up_bytes.load(Ordering::Relaxed);
        let total_down_bytes = self.global_down_bytes.load(Ordering::Relaxed);

        let (up_mbps, down_mbps, speed_history, ticked) = {
            let mut rate = self.rate_state.write();
            let elapsed = rate.last_tick.elapsed().as_secs_f64();
            let mut ticked = false;
            if elapsed >= 0.5 {
                ticked = true;
                let d_up = total_up_bytes.saturating_sub(rate.last_up);
                let d_down = total_down_bytes.saturating_sub(rate.last_down);
                rate.up_mbps = (d_up as f64 / elapsed) / (1024.0 * 1024.0);
                rate.down_mbps = (d_down as f64 / elapsed) / (1024.0 * 1024.0);
                rate.last_up = total_up_bytes;
                rate.last_down = total_down_bytes;
                rate.last_tick = Instant::now();
                if rate.history.len() >= SPEED_HISTORY_LEN {
                    rate.history.pop_front();
                }
                let sample = (rate.up_mbps as f32, rate.down_mbps as f32);
                rate.history.push_back(sample);
            }
            let hist: Vec<(f32, f32)> = rate.history.iter().copied().collect();
            (rate.up_mbps, rate.down_mbps, hist, ticked)
        };
        if ticked {
            self.prune_expired_logs();
        }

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

        let mut recent_out = Vec::new();
        {
            let mut recent = self.recent_clients.write();
            recent.retain(|_, v| {
                v.last_instant.elapsed() <= Duration::from_secs(RECENT_CLIENT_TTL_SECS)
            });
            recent_out.extend(recent.values().cloned());
        }
        recent_out.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));

        TelemetrySnapshot {
            sessions: sessions_out,
            recent_clients: recent_out,
            total_up_mbps: up_mbps,
            total_down_mbps: down_mbps,
            total_up_bytes,
            total_down_bytes,
            active_connections,
            speed_history,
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
