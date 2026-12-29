pub mod models;

use anyhow::{Context, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use directories::ProjectDirs;
use rand::RngCore;
use std::fs;
use std::path::{Path, PathBuf};

use crate::core::auth::{compute_digest_ha1, hash_password};
pub use models::*;

pub const WEBDAV_REALM: &str = "ProtoDeck";

/// Handles local ChaCha20-Poly1305 encryption for sensitive credential blobs stored in config.toml.
#[derive(Clone)]
pub struct ConfigCrypto {
    key: [u8; 32],
}

impl ConfigCrypto {
    pub fn load_or_create(data_dir: &Path) -> Result<Self> {
        fs::create_dir_all(data_dir)?;
        let key_path = data_dir.join("master.key");
        if key_path.exists() {
            let raw = fs::read(&key_path).context("Failed to read master.key")?;
            if raw.len() == 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(&raw);
                return Ok(Self { key });
            }
        }
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        fs::write(&key_path, &key).context("Failed to write master.key")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
        }
        Ok(Self { key })
    }

    pub fn from_key(key: [u8; 32]) -> Self {
        Self { key }
    }

    pub fn encrypt_string(&self, plaintext: &str) -> Result<String> {
        let cipher = ChaCha20Poly1305::new_from_slice(&self.key)
            .map_err(|e| anyhow::anyhow!("Invalid ChaCha20 key: {}", e))?;
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_bytes())
            .map_err(|e| anyhow::anyhow!("Encryption failed: {}", e))?;
        Ok(format!(
            "enc:v1:{}:{}",
            hex::encode(nonce_bytes),
            hex::encode(ciphertext)
        ))
    }

    pub fn decrypt_string(&self, encoded: &str) -> Result<String> {
        let rest = encoded
            .strip_prefix("enc:v1:")
            .ok_or_else(|| anyhow::anyhow!("Unsupported ciphertext format"))?;
        let (nonce_hex, ct_hex) = rest
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("Malformed encrypted blob"))?;
        let nonce_bytes = hex::decode(nonce_hex)?;
        let ct_bytes = hex::decode(ct_hex)?;
        if nonce_bytes.len() != 12 {
            anyhow::bail!("Invalid nonce length");
        }
        let cipher = ChaCha20Poly1305::new_from_slice(&self.key)
            .map_err(|e| anyhow::anyhow!("Invalid ChaCha20 key: {}", e))?;
        let plaintext = cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ct_bytes.as_ref())
            .map_err(|e| anyhow::anyhow!("Decryption failed: {}", e))?;
        Ok(String::from_utf8(plaintext)?)
    }
}

pub struct ConfigStore {
    pub data_dir: PathBuf,
    pub config_path: PathBuf,
    pub crypto: ConfigCrypto,
}

impl ConfigStore {
    pub fn default_store() -> Result<Self> {
        let data_dir = ProjectDirs::from("com", "protodeck", "ProtoDeck")
            .map(|p| p.data_local_dir().to_path_buf())
            .unwrap_or_else(|| PathBuf::from("./protodeck_data"));
        Self::in_dir(data_dir)
    }

    pub fn in_dir(data_dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&data_dir)?;
        let crypto = ConfigCrypto::load_or_create(&data_dir)?;
        let config_path = data_dir.join("config.toml");
        Ok(Self {
            data_dir,
            config_path,
            crypto,
        })
    }

    pub fn load_or_init(&self) -> Result<AppConfig> {
        if self.config_path.exists() {
            let content = fs::read_to_string(&self.config_path)
                .with_context(|| format!("Failed to read {}", self.config_path.display()))?;
            let cfg: AppConfig = toml::from_str(&content)
                .with_context(|| format!("Failed to parse {}", self.config_path.display()))?;
            Ok(cfg)
        } else {
            let default_cfg = self.create_starter_config()?;
            self.save(&default_cfg)?;
            Ok(default_cfg)
        }
    }

    pub fn save(&self, config: &AppConfig) -> Result<()> {
        fs::create_dir_all(&self.data_dir)?;
        let serialized = toml::to_string_pretty(config)?;
        let tmp_path = self.data_dir.join("config.toml.tmp");
        fs::write(&tmp_path, serialized)?;
        atomic_replace_file(&tmp_path, &self.config_path)?;
        Ok(())
    }

    pub fn create_starter_config(&self) -> Result<AppConfig> {
        let default_share = self.data_dir.join("shared_inbox");
        let _ = fs::create_dir_all(&default_share);

        let default_password = "protodeck";
        let password_hash = hash_password(default_password)?;
        let ha1 = compute_digest_ha1("admin", WEBDAV_REALM, default_password);
        let digest_ha1_enc = Some(self.crypto.encrypt_string(&ha1)?);

        let admin_user = UserAccount {
            id: "u1".to_string(),
            username: "admin".to_string(),
            password_hash,
            digest_ha1_enc,
            ssh_public_keys: Vec::new(),
            enabled: true,
            mounts: vec![VirtualMount {
                virtual_path: "/inbox".to_string(),
                host_path: default_share.to_string_lossy().to_string(),
                permission: MountPermission::ReadWrite,
            }],
        };

        let webdav_profile = ServerProfile {
            id: "p_webdav".to_string(),
            name: "WebDAV Kantor (X-plore)".to_string(),
            protocol: ProtocolKind::WebDav,
            bind_ip: "0.0.0.0".to_string(),
            port: 5000,
            auto_start: false,
            allowed_users: vec!["u1".to_string()],
            bandwidth_limit_mbps: None,
            webdav_auth_mode: WebDavAuthMode::StrictBasic,
            webdav_path_prefix: String::new(),
            enable_browser_ui: true,
            ..ServerProfile::default()
        };

        let sftp_profile = ServerProfile {
            id: "p_sftp".to_string(),
            name: "SFTP Dokumen Aman".to_string(),
            protocol: ProtocolKind::Sftp,
            bind_ip: "0.0.0.0".to_string(),
            port: 2222,
            auto_start: false,
            allowed_users: vec!["u1".to_string()],
            bandwidth_limit_mbps: None,
            sftp_allow_password: true,
            sftp_allow_pubkey: true,
            ..ServerProfile::default()
        };

        let ftp_profile = ServerProfile {
            id: "p_ftp".to_string(),
            name: "FTP Legacy (Anti-Drop)".to_string(),
            protocol: ProtocolKind::Ftp,
            bind_ip: "0.0.0.0".to_string(),
            port: 2121,
            auto_start: false,
            allowed_users: vec!["u1".to_string()],
            bandwidth_limit_mbps: None,
            ftp_passive_start: 50000,
            ftp_passive_end: 50050,
            ftp_idle_timeout_secs: 300,
            ftp_external_ip: None,
            ftp_enable_ftps: false,
            ftp_keepalive_secs: 30,
            ..ServerProfile::default()
        };

        Ok(AppConfig {
            general: GeneralConfig::default(),
            security: SecurityConfig::default(),
            users: vec![admin_user],
            profiles: vec![webdav_profile, sftp_profile, ftp_profile],
        })
    }

    pub fn host_key_path(&self) -> PathBuf {
        self.data_dir.join("sftp_host_ed25519.key")
    }

    pub fn ftps_cert_paths(&self) -> (PathBuf, PathBuf) {
        (
            self.data_dir.join("ftps_cert.pem"),
            self.data_dir.join("ftps_key.pem"),
        )
    }
}

/// Atomically replace `dst` with `src`, working reliably on Windows even when `dst` already exists.
#[cfg(windows)]
pub fn atomic_replace_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    let src_w: Vec<u16> = OsStr::new(src).encode_wide().chain(Some(0)).collect();
    let dst_w: Vec<u16> = OsStr::new(dst).encode_wide().chain(Some(0)).collect();
    let ok = unsafe {
        MoveFileExW(
            src_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
pub fn atomic_replace_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::rename(src, dst)
}
