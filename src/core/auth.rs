use anyhow::{anyhow, Result};
use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use chrono::{DateTime, Duration, Local};
use ipnet::IpNet;
use md5::{Digest, Md5};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use crate::config::models::{IpFilterMode, ProtocolKind, SecurityConfig, UserAccount};
use crate::config::{ConfigCrypto, WEBDAV_REALM};

pub fn hash_password(plain: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    let hash = argon2
        .hash_password(plain.as_bytes(), &salt)
        .map_err(|e| anyhow!("Password hashing error: {}", e))?;
    Ok(hash.to_string())
}

pub fn verify_password(plain: &str, password_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(password_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(plain.as_bytes(), &parsed)
        .is_ok()
}

pub fn compute_digest_ha1(username: &str, realm: &str, password: &str) -> String {
    let mut hasher = Md5::new();
    hasher.update(format!("{}:{}:{}", username, realm, password).as_bytes());
    hex::encode(hasher.finalize())
}

pub fn compute_digest_response(
    ha1: &str,
    nonce: &str,
    nc: Option<&str>,
    cnonce: Option<&str>,
    qop: Option<&str>,
    method: &str,
    uri: &str,
) -> String {
    let mut h2 = Md5::new();
    h2.update(format!("{}:{}", method, uri).as_bytes());
    let ha2 = hex::encode(h2.finalize());

    let mut resp = Md5::new();
    if let (Some(qop), Some(nc), Some(cnonce)) = (qop, nc, cnonce) {
        resp.update(format!("{}:{}:{}:{}:{}:{}", ha1, nonce, nc, cnonce, qop, ha2).as_bytes());
    } else {
        resp.update(format!("{}:{}:{}", ha1, nonce, ha2).as_bytes());
    }
    hex::encode(resp.finalize())
}

pub fn verify_ssh_public_key(user: &UserAccount, incoming_key: &russh::keys::PublicKey) -> bool {
    let incoming_data = incoming_key.key_data();
    for line in &user.ssh_public_keys {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(parsed) = russh::keys::PublicKey::from_openssh(trimmed) {
            if parsed.key_data() == incoming_data {
                return true;
            }
        }
    }
    false
}

#[derive(Debug, Clone)]
pub struct BannedIpInfo {
    pub ip: IpAddr,
    pub banned_at: DateTime<Local>,
    pub expires_at: DateTime<Local>,
    pub attempts: u32,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpBlockReason {
    NotInWhitelist,
    InBlacklist,
    AutoBanned { remaining_secs: i64 },
}

impl std::fmt::Display for IpBlockReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IpBlockReason::NotInWhitelist => write!(f, "IP not in allowed CIDR whitelist"),
            IpBlockReason::InBlacklist => write!(f, "IP matched blocked CIDR blacklist"),
            IpBlockReason::AutoBanned { remaining_secs } => {
                write!(f, "IP temporarily banned ({}s remaining)", remaining_secs)
            }
        }
    }
}

#[derive(Debug)]
struct FailureRecord {
    timestamps: Vec<DateTime<Local>>,
}

struct SecurityState {
    config: SecurityConfig,
    allowed_nets: Vec<IpNet>,
    blocked_nets: Vec<IpNet>,
    failures: HashMap<IpAddr, FailureRecord>,
    banned: HashMap<IpAddr, BannedIpInfo>,
}

impl SecurityState {
    fn from_config(config: SecurityConfig) -> Self {
        let allowed_nets = parse_cidrs(&config.allowed_cidrs);
        let blocked_nets = parse_cidrs(&config.blocked_cidrs);
        Self {
            config,
            allowed_nets,
            blocked_nets,
            failures: HashMap::new(),
            banned: HashMap::new(),
        }
    }
}

fn parse_cidrs(entries: &[String]) -> Vec<IpNet> {
    entries
        .iter()
        .filter_map(|s| {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return None;
            }
            if let Ok(net) = trimmed.parse::<IpNet>() {
                Some(net)
            } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
                Some(IpNet::from(ip))
            } else {
                None
            }
        })
        .collect()
}

/// Shared security gatekeeper enforcing CIDR whitelist/blacklist and anti-brute-force auto-ban.
#[derive(Clone)]
pub struct SecurityGuard {
    state: Arc<RwLock<SecurityState>>,
    crypto: ConfigCrypto,
}

impl SecurityGuard {
    pub fn new(config: SecurityConfig, crypto: ConfigCrypto) -> Self {
        Self {
            state: Arc::new(RwLock::new(SecurityState::from_config(config))),
            crypto,
        }
    }

    pub fn update_config(&self, config: SecurityConfig) {
        let mut guard = self.state.write();
        guard.allowed_nets = parse_cidrs(&config.allowed_cidrs);
        guard.blocked_nets = parse_cidrs(&config.blocked_cidrs);
        guard.config = config;
    }

    pub fn check_ip(&self, ip: IpAddr) -> Result<(), IpBlockReason> {
        let now = Local::now();
        {
            let mut guard = self.state.write();
            if let Some(ban) = guard.banned.get(&ip) {
                if ban.expires_at > now {
                    let remaining = (ban.expires_at - now).num_seconds().max(1);
                    return Err(IpBlockReason::AutoBanned {
                        remaining_secs: remaining,
                    });
                } else {
                    guard.banned.remove(&ip);
                }
            }
        }

        let guard = self.state.read();
        match guard.config.ip_filter_mode {
            IpFilterMode::Disabled => Ok(()),
            IpFilterMode::AllowList => {
                if guard.allowed_nets.iter().any(|net| net.contains(&ip)) {
                    Ok(())
                } else {
                    Err(IpBlockReason::NotInWhitelist)
                }
            }
            IpFilterMode::BlockList => {
                if guard.blocked_nets.iter().any(|net| net.contains(&ip)) {
                    Err(IpBlockReason::InBlacklist)
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Record a failed auth attempt. Returns `true` if this failure triggered an auto-ban.
    pub fn record_auth_failure(&self, ip: IpAddr, username: &str, protocol: ProtocolKind) -> bool {
        let now = Local::now();
        let mut guard = self.state.write();
        let max_attempts = guard.config.max_failed_attempts.max(1);
        let window = Duration::seconds(guard.config.fail_window_secs.max(10) as i64);
        let ban_dur = Duration::seconds(guard.config.ban_duration_secs.max(10) as i64);

        let rec = guard.failures.entry(ip).or_insert_with(|| FailureRecord {
            timestamps: Vec::new(),
        });
        rec.timestamps.retain(|ts| now - *ts <= window);
        rec.timestamps.push(now);
        let count = rec.timestamps.len() as u32;

        if count >= max_attempts {
            guard.failures.remove(&ip);
            guard.banned.insert(
                ip,
                BannedIpInfo {
                    ip,
                    banned_at: now,
                    expires_at: now + ban_dur,
                    attempts: count,
                    reason: format!(
                        "{} failed {} logins (last user: '{}')",
                        count,
                        protocol.label(),
                        username
                    ),
                },
            );
            return true;
        }
        false
    }

    pub fn record_auth_success(&self, ip: IpAddr) {
        let mut guard = self.state.write();
        guard.failures.remove(&ip);
    }

    pub fn unban_ip(&self, ip: IpAddr) -> bool {
        let mut guard = self.state.write();
        guard.failures.remove(&ip);
        guard.banned.remove(&ip).is_some()
    }

    pub fn unban_all(&self) {
        let mut guard = self.state.write();
        guard.failures.clear();
        guard.banned.clear();
    }

    pub fn list_banned(&self) -> Vec<BannedIpInfo> {
        let now = Local::now();
        let mut guard = self.state.write();
        guard.banned.retain(|_, info| info.expires_at > now);
        let mut list: Vec<BannedIpInfo> = guard.banned.values().cloned().collect();
        list.sort_by(|a, b| b.banned_at.cmp(&a.banned_at));
        list
    }

    pub fn decrypt_digest_ha1(&self, user: &UserAccount) -> Option<String> {
        let enc = user.digest_ha1_enc.as_ref()?;
        self.crypto.decrypt_string(enc).ok()
    }

    pub fn encrypt_digest_ha1(&self, username: &str, password: &str) -> Result<String> {
        let ha1 = compute_digest_ha1(username, WEBDAV_REALM, password);
        self.crypto.encrypt_string(&ha1)
    }
}

/// Helper to authenticate a user against a profile's allowed_users list using username & password.
pub fn authenticate_password<'a>(
    users: &'a [UserAccount],
    allowed_user_ids: &[String],
    username: &str,
    password: &str,
) -> Option<&'a UserAccount> {
    users.iter().find(|u| {
        u.enabled
            && u.username == username
            && (allowed_user_ids.is_empty() || allowed_user_ids.contains(&u.id))
            && verify_password(password, &u.password_hash)
    })
}

/// Helper to find an allowed user by username.
pub fn find_allowed_user<'a>(
    users: &'a [UserAccount],
    allowed_user_ids: &[String],
    username: &str,
) -> Option<&'a UserAccount> {
    users.iter().find(|u| {
        u.enabled
            && u.username == username
            && (allowed_user_ids.is_empty() || allowed_user_ids.contains(&u.id))
    })
}
