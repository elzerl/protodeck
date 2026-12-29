use anyhow::{Context, Result};
use async_trait::async_trait;
use russh::server::{Auth, Config, Handler as SshHandler, Msg, Session};
use russh::keys::ssh_key::{rand_core::OsRng, Algorithm, LineEnding};
use russh::keys::{PrivateKey, PublicKey};
use russh::{Channel, ChannelId};
use russh_sftp::protocol::{
    Attrs, Data, File as SftpFile, FileAttributes, Handle, Name, OpenFlags, Status, StatusCode,
    Version,
};
use socket2::{SockRef, TcpKeepalive};
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::config::models::{ProtocolKind, UserAccount};
use crate::core::auth::{authenticate_password, find_allowed_user, verify_ssh_public_key};
use crate::core::telemetry::{BandwidthLimiter, LogLevel, SessionGuard, SessionStatus};
use crate::core::vfs::{
    AtomicUploadTarget, ResolvedPath, VfsEntry, VfsError, VfsOp, VirtualFileSystem,
};
use crate::servers::{ServerContext, ServerInstance};

pub struct SftpServer;

#[async_trait]
impl ServerInstance for SftpServer {
    async fn run(&self, ctx: ServerContext) -> Result<()> {
        let host_key_path = ctx.data_dir.join("sftp_host_ed25519.key");
        let host_key = load_or_create_ed25519_key(&host_key_path)?;

        let mut ssh_cfg = Config::default();
        ssh_cfg.auth_rejection_time = Duration::from_millis(250);
        ssh_cfg.auth_rejection_time_initial = Some(Duration::from_millis(0));
        ssh_cfg.inactivity_timeout = Some(Duration::from_secs(600));
        ssh_cfg.keepalive_interval = Some(Duration::from_secs(30));
        ssh_cfg.keys.push(host_key);
        let ssh_cfg = Arc::new(ssh_cfg);

        let bind_ip: IpAddr = ctx
            .profile
            .bind_ip
            .parse()
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let addr = SocketAddr::new(bind_ip, ctx.profile.port);
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("SFTP failed to bind {}", addr))?;
        ctx.signal_ready(Ok(()));

        ctx.telemetry.log(
            LogLevel::Info,
            Some(ProtocolKind::Sftp),
            None,
            format!(
                "SFTP '{}' listening on sftp://{} (Ed25519 key persistent)",
                ctx.profile.name, addr
            ),
        );

        let cancel = ctx.cancel.clone();
        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    break;
                }
                accept_res = listener.accept() => {
                    let (stream, peer) = match accept_res {
                        Ok(pair) => pair,
                        Err(err) => {
                            ctx.telemetry.log(
                                LogLevel::Error,
                                Some(ProtocolKind::Sftp),
                                None,
                                format!("SFTP accept error: {}", err),
                            );
                            continue;
                        }
                    };

                    let client_ip = peer.ip();
                    if let Err(reason) = ctx.security.check_ip(client_ip) {
                        ctx.telemetry.log(
                            LogLevel::Warn,
                            Some(ProtocolKind::Sftp),
                            Some(client_ip),
                            format!("Blocked SFTP connection: {}", reason),
                        );
                        drop(stream);
                        continue;
                    }

                    // Enable TCP Keep-Alive to resist cross-gateway router drops
                    let sock_ref = SockRef::from(&stream);
                    let ka = TcpKeepalive::new()
                        .with_time(Duration::from_secs(30))
                        .with_interval(Duration::from_secs(10));
                    let _ = sock_ref.set_tcp_keepalive(&ka);

                    let conn_cfg = ssh_cfg.clone();
                    let conn_ctx = ctx.clone();
                    let conn_cancel = cancel.child_token();
                    tokio::spawn(async move {
                        let handler = ProtoSshHandler::new(conn_ctx.clone(), client_ip, conn_cancel.clone());
                        let session_fut = russh::server::run_stream(conn_cfg, stream, handler);
                        tokio::select! {
                            _ = conn_cancel.cancelled() => {}
                            res = session_fut => {
                                if let Ok(running) = res {
                                    tokio::select! {
                                        _ = conn_cancel.cancelled() => {}
                                        _ = running => {}
                                    }
                                }
                            }
                        }
                    });
                }
            }
        }

        ctx.telemetry.log(
            LogLevel::Info,
            Some(ProtocolKind::Sftp),
            None,
            format!("SFTP '{}' stopped cleanly", ctx.profile.name),
        );
        Ok(())
    }
}

pub fn load_or_create_ed25519_key(path: &Path) -> Result<PrivateKey> {
    if path.exists() {
        let pem = fs::read_to_string(path)
            .with_context(|| format!("Failed to read SFTP host key {}", path.display()))?;
        if let Ok(key) = PrivateKey::from_openssh(&pem) {
            return Ok(key);
        }
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)
        .map_err(|e| anyhow::anyhow!("Failed to generate Ed25519 host key: {}", e))?;
    let pem = key
        .to_openssh(LineEnding::LF)
        .map_err(|e| anyhow::anyhow!("Failed to encode Ed25519 key: {}", e))?;
    fs::write(path, pem.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(key)
}

struct ProtoSshHandler {
    ctx: ServerContext,
    client_ip: IpAddr,
    conn_cancel: CancellationToken,
    authenticated_user: Option<UserAccount>,
    session_guard: Option<Arc<SessionGuard>>,
    channels: HashMap<ChannelId, Channel<Msg>>,
}

impl ProtoSshHandler {
    fn new(ctx: ServerContext, client_ip: IpAddr, conn_cancel: CancellationToken) -> Self {
        Self {
            ctx,
            client_ip,
            conn_cancel,
            authenticated_user: None,
            session_guard: None,
            channels: HashMap::new(),
        }
    }

    fn complete_auth(&mut self, user: UserAccount, method: &str) {
        self.ctx.security.record_auth_success(self.client_ip);
        let guard = self.ctx.telemetry.register_session(
            self.ctx.profile.id.clone(),
            ProtocolKind::Sftp,
            self.client_ip,
            user.username.clone(),
            self.conn_cancel.clone(),
        );
        self.ctx.telemetry.log(
            LogLevel::Auth,
            Some(ProtocolKind::Sftp),
            Some(self.client_ip),
            format!("SFTP login accepted for '{}' ({})", user.username, method),
        );
        self.authenticated_user = Some(user);
        self.session_guard = Some(Arc::new(guard));
    }

    fn record_failure(&self, username: &str, method: &str) {
        let banned =
            self.ctx
                .security
                .record_auth_failure(self.client_ip, username, ProtocolKind::Sftp);
        self.ctx.telemetry.log(
            LogLevel::Auth,
            Some(ProtocolKind::Sftp),
            Some(self.client_ip),
            if banned {
                format!(
                    "SFTP {} auth failed for '{}' — IP AUTO-BANNED",
                    method, username
                )
            } else {
                format!("SFTP {} auth failed for '{}'", method, username)
            },
        );
    }
}

impl SshHandler for ProtoSshHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if !self.ctx.profile.sftp_allow_password {
            return Ok(Auth::reject());
        }
        if self.ctx.security.check_ip(self.client_ip).is_err() {
            return Ok(Auth::reject());
        }
        if let Some(account) = authenticate_password(
            &self.ctx.users,
            &self.ctx.profile.allowed_users,
            user,
            password,
        ) {
            self.complete_auth(account.clone(), "password");
            Ok(Auth::Accept)
        } else {
            self.record_failure(user, "password");
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        if !self.ctx.profile.sftp_allow_pubkey {
            return Ok(Auth::reject());
        }
        if self.ctx.security.check_ip(self.client_ip).is_err() {
            return Ok(Auth::reject());
        }
        if let Some(account) =
            find_allowed_user(&self.ctx.users, &self.ctx.profile.allowed_users, user)
        {
            if verify_ssh_public_key(account, public_key) {
                return Ok(Auth::Accept);
            }
        }
        Ok(Auth::reject())
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        if !self.ctx.profile.sftp_allow_pubkey {
            return Ok(Auth::reject());
        }
        if let Some(account) =
            find_allowed_user(&self.ctx.users, &self.ctx.profile.allowed_users, user)
        {
            if verify_ssh_public_key(account, public_key) {
                self.complete_auth(account.clone(), "publickey");
                return Ok(Auth::Accept);
            }
        }
        self.record_failure(user, "publickey");
        Ok(Auth::reject())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        if self.authenticated_user.is_none() {
            return Ok(false);
        }
        self.channels.insert(channel.id(), channel);
        Ok(true)
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "sftp" {
            if let (Some(channel), Some(user), Some(guard)) = (
                self.channels.remove(&channel_id),
                self.authenticated_user.clone(),
                self.session_guard.clone(),
            ) {
                session.channel_success(channel_id)?;
                let sftp_handler = ProtoSftpSubsystem::new(
                    self.ctx.clone(),
                    user,
                    self.client_ip,
                    guard,
                );
                russh_sftp::server::run(channel.into_stream(), sftp_handler).await;
                return Ok(());
            }
        }
        session.channel_failure(channel_id)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// SFTP Subsystem Handler backed by VirtualFileSystem
// ---------------------------------------------------------------------------

enum OpenHandle {
    Dir {
        entries: Vec<VfsEntry>,
        read_done: bool,
    },
    ReadFile {
        vpath: String,
        file: std::fs::File,
    },
    WriteFile {
        vpath: String,
        file: std::fs::File,
        atomic: Option<AtomicUploadTarget>,
        written: u64,
    },
}

struct ProtoSftpSubsystem {
    ctx: ServerContext,
    user: UserAccount,
    vfs: VirtualFileSystem,
    client_ip: IpAddr,
    session_guard: Arc<SessionGuard>,
    limiter: BandwidthLimiter,
    handles: HashMap<String, OpenHandle>,
}

impl ProtoSftpSubsystem {
    fn new(
        ctx: ServerContext,
        user: UserAccount,
        client_ip: IpAddr,
        session_guard: Arc<SessionGuard>,
    ) -> Self {
        let vfs = VirtualFileSystem::new(&user.mounts);
        let limiter = BandwidthLimiter::new(ctx.profile.bandwidth_limit_mbps);
        Self {
            ctx,
            user,
            vfs,
            client_ip,
            session_guard,
            limiter,
            handles: HashMap::new(),
        }
    }

    fn next_handle_id(&self) -> String {
        Uuid::new_v4().simple().to_string()
    }
}

fn map_sftp_err(err: VfsError) -> StatusCode {
    match err {
        VfsError::NotFound(_) => StatusCode::NoSuchFile,
        VfsError::PermissionDenied(_)
        | VfsError::TraversalBlocked(_)
        | VfsError::VirtualRootReadOnly => StatusCode::PermissionDenied,
        VfsError::InvalidPath(_) | VfsError::AlreadyExists(_) => StatusCode::Failure,
        VfsError::Io(e) => match e.kind() {
            std::io::ErrorKind::NotFound => StatusCode::NoSuchFile,
            std::io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
            _ => StatusCode::Failure,
        },
    }
}

fn entry_to_attrs(entry: &VfsEntry) -> FileAttributes {
    let mtime = entry
        .modified
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    let mut attrs = FileAttributes {
        size: Some(entry.size),
        uid: Some(1000),
        user: Some("protodeck".to_string()),
        gid: Some(1000),
        group: Some("protodeck".to_string()),
        permissions: Some(if entry.is_dir { 0o040755 } else { 0o100644 }),
        atime: Some(mtime),
        mtime: Some(mtime),
    };
    attrs.set_dir(entry.is_dir);
    attrs.set_regular(!entry.is_dir);
    attrs
}

fn ok_status(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "OK".to_string(),
        language_tag: "en-US".to_string(),
    }
}

impl russh_sftp::server::Handler for ProtoSftpSubsystem {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        let _ = version;
        Ok(Version::new())
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let norm = if path.is_empty() || path == "." {
            "/".to_string()
        } else {
            VirtualFileSystem::normalize_virtual_path(&path).map_err(map_sftp_err)?
        };
        Ok(Name {
            id,
            files: vec![SftpFile::dummy(norm)],
        })
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let entry = self.vfs.metadata(&path).map_err(map_sftp_err)?;
        Ok(Attrs {
            id,
            attrs: entry_to_attrs(&entry),
        })
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        self.stat(id, path).await
    }

    async fn fstat(&mut self, id: u32, handle: String) -> Result<Attrs, Self::Error> {
        let h = self.handles.get(&handle).ok_or(StatusCode::NoSuchFile)?;
        let attrs = match h {
            OpenHandle::Dir { .. } => {
                let mut a = FileAttributes::default();
                a.set_dir(true);
                a.permissions = Some(0o040755);
                a
            }
            OpenHandle::ReadFile { file, .. } | OpenHandle::WriteFile { file, .. } => {
                let meta = file.metadata().map_err(|_| StatusCode::Failure)?;
                let mtime = meta
                    .modified()
                    .unwrap_or(SystemTime::UNIX_EPOCH)
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as u32)
                    .unwrap_or(0);
                let mut a = FileAttributes {
                    size: Some(meta.len()),
                    mtime: Some(mtime),
                    atime: Some(mtime),
                    permissions: Some(0o100644),
                    ..Default::default()
                };
                a.set_regular(true);
                a
            }
        };
        Ok(Attrs { id, attrs })
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        let entries = self.vfs.list_dir(&path).map_err(map_sftp_err)?;
        let handle_id = self.next_handle_id();
        self.handles.insert(
            handle_id.clone(),
            OpenHandle::Dir {
                entries,
                read_done: false,
            },
        );
        Ok(Handle {
            id,
            handle: handle_id,
        })
    }

    async fn readdir(&mut self, id: u32, handle: String) -> Result<Name, Self::Error> {
        let h = self.handles.get_mut(&handle).ok_or(StatusCode::NoSuchFile)?;
        match h {
            OpenHandle::Dir { entries, read_done } => {
                if *read_done {
                    return Err(StatusCode::Eof);
                }
                *read_done = true;
                let files = entries
                    .iter()
                    .map(|e| SftpFile::new(e.name.clone(), entry_to_attrs(e)))
                    .collect();
                Ok(Name { id, files })
            }
            _ => Err(StatusCode::Failure),
        }
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let is_write = pflags.contains(OpenFlags::WRITE)
            || pflags.contains(OpenFlags::CREATE)
            || pflags.contains(OpenFlags::TRUNCATE);

        let handle_id = self.next_handle_id();

        if is_write {
            let atomic = self
                .vfs
                .prepare_atomic_upload(&filename)
                .map_err(map_sftp_err)?;
            let file = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&atomic.temp_path)
                .map_err(|_| StatusCode::Failure)?;
            self.session_guard
                .set_activity(SessionStatus::Uploading, Some(filename.clone()));
            self.handles.insert(
                handle_id.clone(),
                OpenHandle::WriteFile {
                    vpath: filename,
                    file,
                    atomic: Some(atomic),
                    written: 0,
                },
            );
            return Ok(Handle {
                id,
                handle: handle_id,
            });
        }

        let resolved = self
            .vfs
            .authorize(&filename, VfsOp::Read)
            .map_err(map_sftp_err)?;
        match resolved {
            ResolvedPath::VirtualRoot => Err(StatusCode::PermissionDenied),
            ResolvedPath::Host { host_path, .. } => {
                let file = fs::File::open(&host_path).map_err(|e| {
                    if e.kind() == std::io::ErrorKind::NotFound {
                        StatusCode::NoSuchFile
                    } else {
                        StatusCode::PermissionDenied
                    }
                })?;
                self.session_guard
                    .set_activity(SessionStatus::Downloading, Some(filename.clone()));
                self.handles.insert(
                    handle_id.clone(),
                    OpenHandle::ReadFile {
                        vpath: filename,
                        file,
                    },
                );
                Ok(Handle {
                    id,
                    handle: handle_id,
                })
            }
        }
    }

    async fn read(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let h = self.handles.get_mut(&handle).ok_or(StatusCode::NoSuchFile)?;
        match h {
            OpenHandle::ReadFile { file, .. } => {
                file.seek(SeekFrom::Start(offset))
                    .map_err(|_| StatusCode::Failure)?;
                let cap = (len as usize).min(256 * 1024);
                let mut buf = vec![0u8; cap];
                let n = file.read(&mut buf).map_err(|_| StatusCode::Failure)?;
                if n == 0 {
                    return Err(StatusCode::Eof);
                }
                buf.truncate(n);
                self.session_guard.add_download(n as u64);
                self.limiter.consume(n).await;
                Ok(Data { id, data: buf })
            }
            _ => Err(StatusCode::Failure),
        }
    }

    async fn write(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let h = self.handles.get_mut(&handle).ok_or(StatusCode::NoSuchFile)?;
        match h {
            OpenHandle::WriteFile { file, written, .. } => {
                file.seek(SeekFrom::Start(offset))
                    .map_err(|_| StatusCode::Failure)?;
                file.write_all(&data).map_err(|_| StatusCode::Failure)?;
                let n = data.len();
                *written += n as u64;
                self.session_guard.add_upload(n as u64);
                self.limiter.consume(n).await;
                Ok(ok_status(id))
            }
            _ => Err(StatusCode::Failure),
        }
    }

    async fn close(&mut self, id: u32, handle: String) -> Result<Status, Self::Error> {
        if let Some(h) = self.handles.remove(&handle) {
            match h {
                OpenHandle::WriteFile {
                    vpath,
                    mut file,
                    mut atomic,
                    written,
                } => {
                    let _ = file.flush();
                    let _ = file.sync_data();
                    drop(file);
                    if let Some(target) = atomic.take() {
                        target.commit().map_err(map_sftp_err)?;
                        self.ctx.telemetry.log(
                            LogLevel::Transfer,
                            Some(ProtocolKind::Sftp),
                            Some(self.client_ip),
                            format!(
                                "SFTP uploaded '{}' ({} bytes) by '{}'",
                                vpath, written, self.user.username
                            ),
                        );
                    }
                }
                OpenHandle::ReadFile { vpath, .. } => {
                    self.ctx.telemetry.log(
                        LogLevel::Transfer,
                        Some(ProtocolKind::Sftp),
                        Some(self.client_ip),
                        format!("SFTP downloaded '{}' by '{}'", vpath, self.user.username),
                    );
                }
                OpenHandle::Dir { .. } => {}
            }
        }
        self.session_guard.set_activity(SessionStatus::Idle, None);
        Ok(ok_status(id))
    }

    async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
        self.vfs.remove_file(&filename).map_err(map_sftp_err)?;
        self.ctx.telemetry.log(
            LogLevel::Transfer,
            Some(ProtocolKind::Sftp),
            Some(self.client_ip),
            format!("SFTP removed '{}' by '{}'", filename, self.user.username),
        );
        Ok(ok_status(id))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: String,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        self.vfs.create_dir(&path).map_err(map_sftp_err)?;
        Ok(ok_status(id))
    }

    async fn rmdir(&mut self, id: u32, path: String) -> Result<Status, Self::Error> {
        self.vfs.remove_dir(&path, false).map_err(map_sftp_err)?;
        Ok(ok_status(id))
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: String,
        newpath: String,
    ) -> Result<Status, Self::Error> {
        self.vfs.rename(&oldpath, &newpath).map_err(map_sftp_err)?;
        Ok(ok_status(id))
    }

    async fn setstat(
        &mut self,
        id: u32,
        _path: String,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        Ok(ok_status(id))
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        _handle: String,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        Ok(ok_status(id))
    }
}
