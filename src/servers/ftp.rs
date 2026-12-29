use anyhow::{Context, Result};
use async_trait::async_trait;
use libunftp::auth::{AuthenticationError, Authenticator, Credentials, UserDetail};
use libunftp::options::{PassiveHost, Shutdown};
use libunftp::storage::{Error as StorageError, ErrorKind, Fileinfo, Metadata, StorageBackend};
use libunftp::ServerBuilder;
use std::fmt::{self, Debug, Display};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use crate::config::models::{ProtocolKind, UserAccount};
use crate::core::auth::authenticate_password;
use crate::core::telemetry::{BandwidthLimiter, LogLevel, SessionStatus, TelemetryHub};
use crate::core::vfs::{ResolvedPath, VfsEntry, VfsError, VfsOp, VirtualFileSystem};
use crate::servers::{ServerContext, ServerInstance};

pub struct FtpServer;

#[async_trait]
impl ServerInstance for FtpServer {
    async fn run(&self, ctx: ServerContext) -> Result<()> {
        let bind_addr = format!("{}:{}", ctx.profile.bind_ip, ctx.profile.port);
        let passive_start = ctx.profile.ftp_passive_start.max(1024);
        let passive_end = ctx.profile.ftp_passive_end.max(passive_start);
        let idle_timeout = ctx.profile.ftp_idle_timeout_secs.max(30);

        let auth = Arc::new(ProtoFtpAuthenticator { ctx: ctx.clone() });
        let telemetry = ctx.telemetry.clone();
        let profile_id = ctx.profile.id.clone();
        let limiter = BandwidthLimiter::new(ctx.profile.bandwidth_limit_mbps);

        let mut builder = ServerBuilder::with_authenticator(
            Box::new(move || ProtoFtpStorage {
                telemetry: telemetry.clone(),
                profile_id: profile_id.clone(),
                limiter: limiter.clone(),
            }),
            auth,
        )
        .greeting("Welcome to ProtoDeck Anti-Drop FTP/FTPS Server")
        .passive_ports(passive_start..=passive_end)
        .idle_session_timeout(idle_timeout);

        // External IP Override for cross-gateway NAT/router stability
        if let Some(ext_ip_str) = ctx.profile.ftp_external_ip.as_deref() {
            let trimmed = ext_ip_str.trim();
            if !trimmed.is_empty() {
                if let Ok(v4) = trimmed.parse::<Ipv4Addr>() {
                    builder = builder.passive_host(PassiveHost::Ip(v4));
                } else {
                    builder = builder.passive_host(PassiveHost::Dns(trimmed.to_string()));
                }
            }
        }

        // Optional Explicit FTPS (TLS) with auto-generated persistent self-signed cert
        if ctx.profile.ftp_enable_ftps {
            let cert_path = ctx.data_dir.join("ftps_cert.pem");
            let key_path = ctx.data_dir.join("ftps_key.pem");
            ensure_ftps_certificate(&cert_path, &key_path)?;
            builder = builder.ftps(cert_path, key_path);
        }

        let cancel = ctx.cancel.clone();
        let server = builder
            .shutdown_indicator(async move {
                cancel.cancelled().await;
                Shutdown::new().grace_period(Duration::from_secs(2))
            })
            .build()
            .map_err(|e| anyhow::anyhow!("Failed to build FTP server: {}", e))?;
        ctx.signal_ready(Ok(()));

        ctx.telemetry.log(
            LogLevel::Info,
            Some(ProtocolKind::Ftp),
            None,
            format!(
                "FTP{} '{}' listening on {} (Passive: {}-{}, Idle Timeout: {}s)",
                if ctx.profile.ftp_enable_ftps { "S" } else { "" },
                ctx.profile.name,
                bind_addr,
                passive_start,
                passive_end,
                idle_timeout
            ),
        );

        server
            .listen(bind_addr)
            .await
            .map_err(|e| anyhow::anyhow!("FTP server exited with error: {}", e))?;

        ctx.telemetry.log(
            LogLevel::Info,
            Some(ProtocolKind::Ftp),
            None,
            format!("FTP '{}' stopped cleanly", ctx.profile.name),
        );
        Ok(())
    }
}

fn ensure_ftps_certificate(cert_path: &Path, key_path: &Path) -> Result<()> {
    if cert_path.exists() && key_path.exists() {
        return Ok(());
    }
    if let Some(parent) = cert_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let subject_alt_names = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    let certified = rcgen::generate_simple_self_signed(subject_alt_names)
        .context("Failed to generate self-signed FTPS certificate")?;
    fs::write(cert_path, certified.cert.pem())?;
    fs::write(key_path, certified.key_pair.serialize_pem())?;
    Ok(())
}

// ---------------------------------------------------------------------------
// FTP Authenticator & UserDetail
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ProtoFtpUser {
    account: UserAccount,
    vfs: Arc<VirtualFileSystem>,
}

impl Debug for ProtoFtpUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProtoFtpUser")
            .field("username", &self.account.username)
            .finish()
    }
}

impl Display for ProtoFtpUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.account.username)
    }
}

impl UserDetail for ProtoFtpUser {
    fn account_enabled(&self) -> bool {
        self.account.enabled
    }
}

struct ProtoFtpAuthenticator {
    ctx: ServerContext,
}

impl Debug for ProtoFtpAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProtoFtpAuthenticator").finish()
    }
}

#[async_trait]
impl Authenticator<ProtoFtpUser> for ProtoFtpAuthenticator {
    async fn authenticate(
        &self,
        username: &str,
        creds: &Credentials,
    ) -> Result<ProtoFtpUser, AuthenticationError> {
        let Some(password) = creds.password.as_deref() else {
            return Err(AuthenticationError::BadPassword);
        };

        if let Some(account) = authenticate_password(
            &self.ctx.users,
            &self.ctx.profile.allowed_users,
            username,
            password,
        ) {
            self.ctx.telemetry.log(
                LogLevel::Auth,
                Some(ProtocolKind::Ftp),
                None,
                format!("FTP login accepted for '{}'", username),
            );
            Ok(ProtoFtpUser {
                vfs: Arc::new(VirtualFileSystem::new(&account.mounts)),
                account: account.clone(),
            })
        } else {
            self.ctx.telemetry.log(
                LogLevel::Auth,
                Some(ProtocolKind::Ftp),
                None,
                format!("FTP login rejected for '{}'", username),
            );
            Err(AuthenticationError::BadPassword)
        }
    }
}

// ---------------------------------------------------------------------------
// FTP StorageBackend backed by VirtualFileSystem + AtomicUploadTarget
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ProtoFtpStorage {
    telemetry: TelemetryHub,
    profile_id: String,
    limiter: BandwidthLimiter,
}

impl Debug for ProtoFtpStorage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProtoFtpStorage").finish()
    }
}

#[derive(Debug, Clone)]
struct ProtoFtpMeta {
    len: u64,
    is_dir: bool,
    modified: SystemTime,
}

impl From<VfsEntry> for ProtoFtpMeta {
    fn from(e: VfsEntry) -> Self {
        Self {
            len: e.size,
            is_dir: e.is_dir,
            modified: e.modified,
        }
    }
}

impl Metadata for ProtoFtpMeta {
    fn len(&self) -> u64 {
        self.len
    }
    fn is_dir(&self) -> bool {
        self.is_dir
    }
    fn is_file(&self) -> bool {
        !self.is_dir
    }
    fn is_symlink(&self) -> bool {
        false
    }
    fn modified(&self) -> libunftp::storage::Result<SystemTime> {
        Ok(self.modified)
    }
    fn gid(&self) -> u32 {
        1000
    }
    fn uid(&self) -> u32 {
        1000
    }
}

fn map_ftp_err(err: VfsError) -> StorageError {
    match err {
        VfsError::NotFound(m) => StorageError::new(ErrorKind::PermanentFileNotAvailable, std::io::Error::new(std::io::ErrorKind::NotFound, m)),
        VfsError::PermissionDenied(m) | VfsError::TraversalBlocked(m) => StorageError::new(
            ErrorKind::PermissionDenied,
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, m),
        ),
        VfsError::VirtualRootReadOnly => StorageError::new(
            ErrorKind::PermissionDenied,
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "Virtual root is read-only"),
        ),
        VfsError::InvalidPath(m) | VfsError::AlreadyExists(m) => StorageError::new(
            ErrorKind::FileNameNotAllowedError,
            std::io::Error::new(std::io::ErrorKind::InvalidInput, m),
        ),
        VfsError::Io(e) => StorageError::new(ErrorKind::LocalError, e),
    }
}

fn path_to_vpath<P: AsRef<Path>>(path: P) -> String {
    let raw = path.as_ref().to_string_lossy();
    VirtualFileSystem::normalize_virtual_path(&raw).unwrap_or_else(|_| "/".to_string())
}

#[async_trait]
impl StorageBackend<ProtoFtpUser> for ProtoFtpStorage {
    type Metadata = ProtoFtpMeta;

    async fn metadata<P: AsRef<Path> + Send + Debug>(
        &self,
        user: &ProtoFtpUser,
        path: P,
    ) -> libunftp::storage::Result<Self::Metadata> {
        let vpath = path_to_vpath(path);
        let entry = user.vfs.metadata(&vpath).map_err(map_ftp_err)?;
        Ok(ProtoFtpMeta::from(entry))
    }

    async fn list<P: AsRef<Path> + Send + Debug>(
        &self,
        user: &ProtoFtpUser,
        path: P,
    ) -> libunftp::storage::Result<Vec<Fileinfo<PathBuf, Self::Metadata>>> {
        let vpath = path_to_vpath(path);
        let entries = user.vfs.list_dir(&vpath).map_err(map_ftp_err)?;
        Ok(entries
            .into_iter()
            .map(|e| Fileinfo {
                path: PathBuf::from(&e.name),
                metadata: ProtoFtpMeta::from(e),
            })
            .collect())
    }

    async fn get<P: AsRef<Path> + Send + Debug>(
        &self,
        user: &ProtoFtpUser,
        path: P,
        start_pos: u64,
    ) -> libunftp::storage::Result<Box<dyn AsyncRead + Send + Sync + Unpin>> {
        let vpath = path_to_vpath(path);
        let resolved = user.vfs.authorize(&vpath, VfsOp::Read).map_err(map_ftp_err)?;
        match resolved {
            ResolvedPath::VirtualRoot => Err(StorageError::from(ErrorKind::PermissionDenied)),
            ResolvedPath::Host { host_path, .. } => {
                let mut file = tokio::fs::File::open(&host_path)
                    .await
                    .map_err(|e| StorageError::new(ErrorKind::PermanentFileNotAvailable, e))?;
                if start_pos > 0 {
                    file.seek(std::io::SeekFrom::Start(start_pos))
                        .await
                        .map_err(|e| StorageError::new(ErrorKind::LocalError, e))?;
                }
                let size = file.metadata().await.map(|m| m.len()).unwrap_or(0);
                self.telemetry
                    .add_download_bytes(None, size.saturating_sub(start_pos));
                self.telemetry.log(
                    LogLevel::Transfer,
                    Some(ProtocolKind::Ftp),
                    None,
                    format!("FTP downloading '{}' by '{}'", vpath, user.account.username),
                );
                Ok(Box::new(file))
            }
        }
    }

    async fn put<P: AsRef<Path> + Send + Debug, R: AsyncRead + Send + Sync + Unpin + 'static>(
        &self,
        user: &ProtoFtpUser,
        mut input: R,
        path: P,
        _start_pos: u64,
    ) -> libunftp::storage::Result<u64> {
        let vpath = path_to_vpath(path);
        let atomic = user
            .vfs
            .prepare_atomic_upload(&vpath)
            .map_err(map_ftp_err)?;

        let guard = self.telemetry.register_session(
            self.profile_id.clone(),
            ProtocolKind::Ftp,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            user.account.username.clone(),
            tokio_util::sync::CancellationToken::new(),
        );
        guard.set_activity(SessionStatus::Uploading, Some(vpath.clone()));

        let mut file = tokio::fs::File::create(&atomic.temp_path)
            .await
            .map_err(|e| StorageError::new(ErrorKind::LocalError, e))?;

        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = input
                .read(&mut buf)
                .await
                .map_err(|e| StorageError::new(ErrorKind::LocalError, e))?;
            if n == 0 {
                break;
            }
            file.write_all(&buf[..n])
                .await
                .map_err(|e| StorageError::new(ErrorKind::LocalError, e))?;
            total += n as u64;
            guard.add_upload(n as u64);
            self.limiter.consume(n).await;
        }
        file.flush()
            .await
            .map_err(|e| StorageError::new(ErrorKind::LocalError, e))?;
        let _ = file.sync_data().await;
        drop(file);

        atomic.commit().map_err(map_ftp_err)?;

        self.telemetry.log(
            LogLevel::Transfer,
            Some(ProtocolKind::Ftp),
            None,
            format!(
                "FTP uploaded '{}' ({} bytes) by '{}'",
                vpath, total, user.account.username
            ),
        );
        Ok(total)
    }

    async fn del<P: AsRef<Path> + Send + Debug>(
        &self,
        user: &ProtoFtpUser,
        path: P,
    ) -> libunftp::storage::Result<()> {
        let vpath = path_to_vpath(path);
        user.vfs.remove_file(&vpath).map_err(map_ftp_err)
    }

    async fn mkd<P: AsRef<Path> + Send + Debug>(
        &self,
        user: &ProtoFtpUser,
        path: P,
    ) -> libunftp::storage::Result<()> {
        let vpath = path_to_vpath(path);
        user.vfs.create_dir(&vpath).map_err(map_ftp_err)
    }

    async fn rename<P: AsRef<Path> + Send + Debug>(
        &self,
        user: &ProtoFtpUser,
        from: P,
        to: P,
    ) -> libunftp::storage::Result<()> {
        let from_v = path_to_vpath(from);
        let to_v = path_to_vpath(to);
        user.vfs.rename(&from_v, &to_v).map_err(map_ftp_err)
    }

    async fn rmd<P: AsRef<Path> + Send + Debug>(
        &self,
        user: &ProtoFtpUser,
        path: P,
    ) -> libunftp::storage::Result<()> {
        let vpath = path_to_vpath(path);
        user.vfs.remove_dir(&vpath, false).map_err(map_ftp_err)
    }

    async fn cwd<P: AsRef<Path> + Send + Debug>(
        &self,
        user: &ProtoFtpUser,
        path: P,
    ) -> libunftp::storage::Result<()> {
        let vpath = path_to_vpath(path);
        let meta = user.vfs.metadata(&vpath).map_err(map_ftp_err)?;
        if meta.is_dir {
            Ok(())
        } else {
            Err(StorageError::from(ErrorKind::PermanentDirectoryNotAvailable))
        }
    }
}
