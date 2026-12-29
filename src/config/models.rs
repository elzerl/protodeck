use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolKind {
    WebDav,
    Sftp,
    Ftp,
}

impl ProtocolKind {
    pub fn label(&self) -> &'static str {
        match self {
            ProtocolKind::WebDav => "WebDAV",
            ProtocolKind::Sftp => "SFTP",
            ProtocolKind::Ftp => "FTP/FTPS",
        }
    }

    pub fn scheme(&self, ftps: bool) -> &'static str {
        match self {
            ProtocolKind::WebDav => "http",
            ProtocolKind::Sftp => "sftp",
            ProtocolKind::Ftp => {
                if ftps {
                    "ftpes"
                } else {
                    "ftp"
                }
            }
        }
    }

    pub fn default_port(&self) -> u16 {
        match self {
            ProtocolKind::WebDav => 5000,
            ProtocolKind::Sftp => 2222,
            ProtocolKind::Ftp => 2121,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebDavAuthMode {
    StrictBasic,
    NoAuth,
    Digest,
    PrefixNoAuth,
}

impl WebDavAuthMode {
    pub fn label(&self) -> &'static str {
        match self {
            WebDavAuthMode::StrictBasic => "Strict Basic Auth (X-plore)",
            WebDavAuthMode::NoAuth => "No-Auth / Langsung Buka (seperti Dufs -A)",
            WebDavAuthMode::Digest => "HTTP Digest Auth",
            WebDavAuthMode::PrefixNoAuth => "No-Auth + Secret Path Prefix",
        }
    }

    pub fn short_label(&self) -> &'static str {
        match self {
            WebDavAuthMode::StrictBasic => "Basic",
            WebDavAuthMode::NoAuth => "No-Auth (Dufs)",
            WebDavAuthMode::Digest => "Digest",
            WebDavAuthMode::PrefixNoAuth => "Secret Prefix",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountPermission {
    ReadOnly,
    UploadOnly,
    ReadWrite,
}

impl MountPermission {
    pub fn label(&self) -> &'static str {
        match self {
            MountPermission::ReadOnly => "Read-Only",
            MountPermission::UploadOnly => "Upload-Only (Append)",
            MountPermission::ReadWrite => "Read-Write",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpFilterMode {
    Disabled,
    AllowList,
    BlockList,
}

impl IpFilterMode {
    pub fn label(&self) -> &'static str {
        match self {
            IpFilterMode::Disabled => "Disabled (Allow All)",
            IpFilterMode::AllowList => "Whitelist (Allow Listed CIDRs Only)",
            IpFilterMode::BlockList => "Blacklist (Block Listed CIDRs)",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneralConfig {
    pub start_minimized: bool,
    pub minimize_to_tray: bool,
    pub auto_start_windows: bool,
    pub preferred_display_ip: Option<String>,
    pub master_password_enabled: bool,
    pub master_password_hash: Option<String>,
    pub auto_check_updates: bool,
    pub auto_install_updates: bool,
    pub log_retention_minutes: u64,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            start_minimized: false,
            minimize_to_tray: true,
            auto_start_windows: false,
            preferred_display_ip: None,
            master_password_enabled: false,
            master_password_hash: None,
            auto_check_updates: true,
            auto_install_updates: false,
            log_retention_minutes: 60,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityConfig {
    pub ip_filter_mode: IpFilterMode,
    pub allowed_cidrs: Vec<String>,
    pub blocked_cidrs: Vec<String>,
    pub max_failed_attempts: u32,
    pub fail_window_secs: u64,
    pub ban_duration_secs: u64,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            ip_filter_mode: IpFilterMode::Disabled,
            allowed_cidrs: vec![
                "127.0.0.1/32".to_string(),
                "192.168.0.0/16".to_string(),
                "10.0.0.0/8".to_string(),
            ],
            blocked_cidrs: Vec::new(),
            max_failed_attempts: 5,
            fail_window_secs: 120,
            ban_duration_secs: 600,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VirtualMount {
    pub virtual_path: String,
    pub host_path: String,
    pub permission: MountPermission,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UserAccount {
    pub id: String,
    pub username: String,
    pub password_hash: String,
    /// Encrypted MD5(username:ProtoDeck:password) hex for optional HTTP Digest Auth.
    pub digest_ha1_enc: Option<String>,
    pub ssh_public_keys: Vec<String>,
    pub enabled: bool,
    pub mounts: Vec<VirtualMount>,
}

impl Default for UserAccount {
    fn default() -> Self {
        Self {
            id: format!("u_{}", &Uuid::new_v4().simple().to_string()[..8]),
            username: String::new(),
            password_hash: String::new(),
            digest_ha1_enc: None,
            ssh_public_keys: Vec::new(),
            enabled: true,
            mounts: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerProfile {
    pub id: String,
    pub name: String,
    pub protocol: ProtocolKind,
    pub bind_ip: String,
    pub port: u16,
    pub auto_start: bool,
    pub allowed_users: Vec<String>,
    /// Optional bandwidth cap in MB/s (None = unlimited).
    pub bandwidth_limit_mbps: Option<f64>,

    // WebDAV options
    pub webdav_auth_mode: WebDavAuthMode,
    pub webdav_path_prefix: String,
    pub enable_browser_ui: bool,

    // SFTP options
    pub sftp_allow_password: bool,
    pub sftp_allow_pubkey: bool,

    // FTP / FTPS options
    pub ftp_passive_start: u16,
    pub ftp_passive_end: u16,
    pub ftp_idle_timeout_secs: u64,
    pub ftp_external_ip: Option<String>,
    pub ftp_enable_ftps: bool,
    pub ftp_keepalive_secs: u64,
}

impl Default for ServerProfile {
    fn default() -> Self {
        Self {
            id: format!("p_{}", &Uuid::new_v4().simple().to_string()[..8]),
            name: "New Profile".to_string(),
            protocol: ProtocolKind::WebDav,
            bind_ip: "0.0.0.0".to_string(),
            port: 5000,
            auto_start: false,
            allowed_users: Vec::new(),
            bandwidth_limit_mbps: None,
            webdav_auth_mode: WebDavAuthMode::StrictBasic,
            webdav_path_prefix: String::new(),
            enable_browser_ui: true,
            sftp_allow_password: true,
            sftp_allow_pubkey: true,
            ftp_passive_start: 50000,
            ftp_passive_end: 50050,
            ftp_idle_timeout_secs: 300,
            ftp_external_ip: None,
            ftp_enable_ftps: false,
            ftp_keepalive_secs: 30,
        }
    }
}

impl ServerProfile {
    pub fn normalized_webdav_prefix(&self) -> String {
        let trimmed = self.webdav_path_prefix.trim().trim_matches('/');
        if trimmed.is_empty() {
            String::new()
        } else {
            format!("/{}", trimmed)
        }
    }

    pub fn connect_url(&self, display_ip: &str) -> String {
        let host = if self.bind_ip == "0.0.0.0" || self.bind_ip.is_empty() {
            display_ip
        } else {
            &self.bind_ip
        };
        match self.protocol {
            ProtocolKind::WebDav => {
                let prefix = self.normalized_webdav_prefix();
                if prefix.is_empty() {
                    format!("http://{}:{}/", host, self.port)
                } else {
                    format!("http://{}:{}{}/", host, self.port, prefix)
                }
            }
            ProtocolKind::Sftp => format!("sftp://{}:{}", host, self.port),
            ProtocolKind::Ftp => {
                let scheme = self.protocol.scheme(self.ftp_enable_ftps);
                format!("{}://{}:{}", scheme, host, self.port)
            }
        }
    }

    pub fn firewall_ports_spec(&self) -> String {
        match self.protocol {
            ProtocolKind::Ftp => {
                if self.ftp_passive_start > 0 && self.ftp_passive_end >= self.ftp_passive_start {
                    format!(
                        "{},{}-{}",
                        self.port, self.ftp_passive_start, self.ftp_passive_end
                    )
                } else {
                    self.port.to_string()
                }
            }
            _ => self.port.to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub general: GeneralConfig,
    pub security: SecurityConfig,
    pub users: Vec<UserAccount>,
    pub profiles: Vec<ServerProfile>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            general: GeneralConfig::default(),
            security: SecurityConfig::default(),
            users: Vec::new(),
            profiles: Vec::new(),
        }
    }
}
