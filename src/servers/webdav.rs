use anyhow::{Context, Result};
use async_trait::async_trait;
use axum::{
    body::Body,
    extract::{ConnectInfo, DefaultBodyLimit, Multipart, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::any,
    Router,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use bytes::{Buf, Bytes};
use dav_server::{
    davpath::DavPath,
    fakels::FakeLs,
    fs::{
        DavDirEntry, DavFile, DavMetaData, FsError, FsFuture, FsResult, FsStream,
        GuardedFileSystem, OpenOptions, ReadDirMeta,
    },
    DavHandler,
};
use futures_util::{future, stream};
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use rand::RngCore;
use std::collections::HashMap;
use std::fmt::Debug;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::SystemTime;
use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::config::models::{ProtocolKind, UserAccount, WebDavAuthMode};
use crate::config::WEBDAV_REALM;
use crate::core::auth::{authenticate_password, compute_digest_response, find_allowed_user};
use crate::core::telemetry::{BandwidthLimiter, LogLevel, SessionStatus, TelemetryHub};
use crate::core::vfs::{AtomicUploadTarget, ResolvedPath, VfsEntry, VfsError, VfsOp, VirtualFileSystem};
use crate::servers::{ServerContext, ServerInstance};

/// RFC 3986 unreserved characters kept literal in URL path segments (so `note.txt` stays `note.txt`).
const PATH_SEG_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

const FAVICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect x="3" y="3" width="58" height="58" rx="14" fill="#0f172a" stroke="#38bdf8" stroke-width="4"/><path d="M16 14h18c9 0 15 5.5 15 13.5S43 41 34 41h-9v11h-9V14zm9 8v11h8.5c4.3 0 7-2.2 7-5.5S37.8 22 33.5 22H25z" fill="#38bdf8"/><circle cx="36" cy="50" r="3.6" fill="#38bdf8"/><circle cx="45" cy="50" r="3.6" fill="#22c55e"/><circle cx="53.5" cy="50" r="3.2" fill="#a855f7"/></svg>"##;

pub struct WebDavServer;

#[async_trait]
impl ServerInstance for WebDavServer {
    async fn run(&self, ctx: ServerContext) -> Result<()> {
        let bind_ip: IpAddr = ctx
            .profile
            .bind_ip
            .parse()
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let addr = SocketAddr::new(bind_ip, ctx.profile.port);

        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("WebDAV failed to bind {}", addr))?;
        ctx.signal_ready(Ok(()));

        let prefix = ctx.profile.normalized_webdav_prefix();
        let mut dav_builder = DavHandler::<WebDavSessionCtx>::builder()
            .filesystem(Box::new(DavVfs))
            .locksystem(FakeLs::new())
            .autoindex(false);
        if !prefix.is_empty() {
            dav_builder = dav_builder.strip_prefix(prefix.clone());
        }
        let dav_handler = Arc::new(dav_builder.build_handler());

        let state = Arc::new(WebDavState {
            ctx: ctx.clone(),
            dav_handler,
            prefix,
            limiter: BandwidthLimiter::new(ctx.profile.bandwidth_limit_mbps),
        });

        // Disable Axum's default 2 MB body limit so mobile browser uploads of large photos/videos succeed.
        let app = Router::new()
            .fallback(any(handle_webdav_request))
            .layer(DefaultBodyLimit::disable())
            .with_state(state);

        ctx.telemetry.log(
            LogLevel::Info,
            Some(ProtocolKind::WebDav),
            None,
            format!(
                "WebDAV '{}' listening on http://{} (Auth: {}, Browser UI: {})",
                ctx.profile.name,
                addr,
                ctx.profile.webdav_auth_mode.short_label(),
                if ctx.profile.enable_browser_ui {
                    "ON"
                } else {
                    "OFF"
                }
            ),
        );

        let cancel = ctx.cancel.clone();
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            cancel.cancelled().await;
        })
        .await
        .context("WebDAV server exited with error")?;

        ctx.telemetry.log(
            LogLevel::Info,
            Some(ProtocolKind::WebDav),
            None,
            format!("WebDAV '{}' stopped cleanly", ctx.profile.name),
        );
        Ok(())
    }
}

struct WebDavState {
    ctx: ServerContext,
    dav_handler: Arc<DavHandler<WebDavSessionCtx>>,
    prefix: String,
    limiter: BandwidthLimiter,
}

#[derive(Clone)]
struct WebDavSessionCtx {
    vfs: Arc<VirtualFileSystem>,
    telemetry: TelemetryHub,
    session_id: Uuid,
    limiter: BandwidthLimiter,
    client_ip: IpAddr,
    username: String,
}

async fn handle_webdav_request(
    State(state): State<Arc<WebDavState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    let client_ip = peer.ip();

    // 1. IP CIDR filter & Auto-Ban check
    if let Err(reason) = state.ctx.security.check_ip(client_ip) {
        state.ctx.telemetry.log(
            LogLevel::Warn,
            Some(ProtocolKind::WebDav),
            Some(client_ip),
            format!("Blocked WebDAV request: {}", reason),
        );
        return (StatusCode::FORBIDDEN, format!("Access denied: {}", reason)).into_response();
    }

    let raw_path = req.uri().path().to_string();

    // Built-in health endpoint for Uji Sendiri / self-test probe (unauthenticated, after IP filter).
    if *req.method() == Method::GET && raw_path == "/__protodeck_health" {
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            r#"{"status":"ok","app":"ProtoDeck","protocol":"webdav"}"#,
        )
            .into_response();
    }

    // Inline favicon SVG so browsers don't trigger extra 401/404 noise.
    if *req.method() == Method::GET && raw_path == "/favicon.ico" {
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "image/svg+xml")],
            FAVICON_SVG,
        )
            .into_response();
    }

    // 2. Secret path prefix enforcement (if configured)
    if !state.prefix.is_empty() {
        let prefix_with_slash = format!("{}/", state.prefix);
        if raw_path != state.prefix && !raw_path.starts_with(&prefix_with_slash) {
            return (StatusCode::NOT_FOUND, "Not Found").into_response();
        }
    }

    let html_client = wants_html_ui(req.headers());

    // 3. Authentication (Strict Basic / Digest / PrefixNoAuth)
    let user = match authenticate_webdav(
        &state,
        client_ip,
        req.method(),
        req.uri().path(),
        req.headers(),
        html_client,
    ) {
        Ok(u) => u,
        Err(resp) => return resp,
    };

    let vfs = Arc::new(VirtualFileSystem::new(&user.mounts));

    // Register active session for duration of request
    let req_cancel = CancellationToken::new();
    let session_guard = state.ctx.telemetry.register_session(
        state.ctx.profile.id.clone(),
        ProtocolKind::WebDav,
        client_ip,
        user.username.clone(),
        req_cancel.clone(),
    );

    // 4. Optional Browser Upload UI (Chrome Android / Desktop Browser)
    if state.ctx.profile.enable_browser_ui {
        let vpath = strip_prefix_for_ui(&raw_path, &state.prefix);
        if *req.method() == Method::POST {
            let query = req.uri().query().unwrap_or("");
            if query.contains("action=upload") || query.contains("action=mkdir") {
                return handle_browser_post(
                    state,
                    vfs,
                    &user,
                    &vpath,
                    query.to_string(),
                    client_ip,
                    session_guard,
                    req,
                )
                .await;
            }
        }
        let query = req.uri().query().unwrap_or("");
        if *req.method() == Method::GET && query.split('&').any(|q| q == "json" || q.starts_with("json=")) {
            if let Ok(meta) = vfs.metadata(&vpath) {
                if meta.is_dir {
                    return render_json_listing(&vpath, &vfs);
                }
            }
        }
        if *req.method() == Method::GET && html_client {
            // Serve HTML UI only for directories (let files stream normally)
            if let Ok(meta) = vfs.metadata(&vpath) {
                if meta.is_dir {
                    state.ctx.telemetry.log(
                        LogLevel::Info,
                        Some(ProtocolKind::WebDav),
                        Some(client_ip),
                        format!("Browser opened '{}' (user: {})", vpath, user.username),
                    );
                    return render_browser_ui(&state.ctx.profile.name, &state.prefix, &vpath, &vfs, &user);
                }
            }
        }
    }

    // 5. Standard RFC 4918 WebDAV handling via dav-server
    let method_str = req.method().to_string();
    let req_path_log = raw_path.clone();
    match req.method().as_str() {
        "PUT" => session_guard.set_activity(SessionStatus::Uploading, Some(req_path_log.clone())),
        "GET" => session_guard.set_activity(SessionStatus::Downloading, Some(req_path_log.clone())),
        _ => session_guard.set_activity(SessionStatus::Idle, Some(req_path_log.clone())),
    }

    let dav_ctx = WebDavSessionCtx {
        vfs,
        telemetry: state.ctx.telemetry.clone(),
        session_id: session_guard.id,
        limiter: state.limiter.clone(),
        client_ip,
        username: user.username.clone(),
    };

    let dav_resp = tokio::select! {
        resp = state.dav_handler.handle_guarded(req, dav_ctx) => resp,
        _ = req_cancel.cancelled() => {
            return (StatusCode::SERVICE_UNAVAILABLE, "Session terminated by administrator").into_response();
        }
    };

    let status = dav_resp.status();
    if matches!(method_str.as_str(), "PUT" | "DELETE" | "MKCOL" | "MOVE" | "COPY") {
        state.ctx.telemetry.log(
            LogLevel::Transfer,
            Some(ProtocolKind::WebDav),
            Some(client_ip),
            format!("{} {} -> {} (user: {})", method_str, req_path_log, status.as_u16(), user.username),
        );
    }

    let (parts, body) = dav_resp.into_parts();
    let axum_body = Body::new(body);
    Response::from_parts(parts, axum_body)
}

fn authenticate_webdav(
    state: &WebDavState,
    client_ip: IpAddr,
    method: &Method,
    uri_path: &str,
    headers: &HeaderMap,
    html_client: bool,
) -> Result<UserAccount, Response> {
    match state.ctx.profile.webdav_auth_mode {
        WebDavAuthMode::NoAuth | WebDavAuthMode::PrefixNoAuth => {
            // Use first allowed user (or first enabled user) as VFS identity — Chroot/ACL still enforced.
            let user = state
                .ctx
                .users
                .iter()
                .find(|u| {
                    u.enabled
                        && (state.ctx.profile.allowed_users.is_empty()
                            || state.ctx.profile.allowed_users.contains(&u.id))
                })
                .cloned();
            match user {
                Some(u) => Ok(u),
                None => Err((StatusCode::FORBIDDEN, "No active user bound to profile").into_response()),
            }
        }
        WebDavAuthMode::StrictBasic => {
            if let Some(auth_val) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
                if let Some(b64) = auth_val
                    .strip_prefix("Basic ")
                    .or_else(|| auth_val.strip_prefix("basic "))
                {
                    if let Ok(decoded) = BASE64.decode(b64.trim()) {
                        if let Ok(cred_str) = String::from_utf8(decoded) {
                            if let Some((username, password)) = cred_str.split_once(':') {
                                if let Some(user) = authenticate_password(
                                    &state.ctx.users,
                                    &state.ctx.profile.allowed_users,
                                    username,
                                    password,
                                ) {
                                    state.ctx.security.record_auth_success(client_ip);
                                    return Ok(user.clone());
                                } else {
                                    record_webdav_failure(state, client_ip, username);
                                    return Err(strict_basic_challenge(html_client));
                                }
                            }
                        }
                    }
                }
            }
            if !client_ip.is_loopback() {
                state.ctx.telemetry.log(
                    LogLevel::Auth,
                    Some(ProtocolKind::WebDav),
                    Some(client_ip),
                    format!("Auth challenge (401 Basic) sent to {} for {}", client_ip, uri_path),
                );
            }
            // IMPORTANT for X-plore Android: send ONLY Strict Basic header, NEVER mix Digest!
            Err(strict_basic_challenge(html_client))
        }
        WebDavAuthMode::Digest => {
            if let Some(auth_val) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
                if let Some(rest) = auth_val.strip_prefix("Digest ") {
                    let params = parse_digest_header(rest);
                    let username = params.get("username").map(String::as_str).unwrap_or("");
                    let nonce = params.get("nonce").map(String::as_str).unwrap_or("");
                    let uri = params.get("uri").map(String::as_str).unwrap_or(uri_path);
                    let response = params.get("response").map(String::as_str).unwrap_or("");
                    let nc = params.get("nc").map(String::as_str);
                    let cnonce = params.get("cnonce").map(String::as_str);
                    let qop = params.get("qop").map(String::as_str);

                    if let Some(user) =
                        find_allowed_user(&state.ctx.users, &state.ctx.profile.allowed_users, username)
                    {
                        if let Some(ha1) = state.ctx.security.decrypt_digest_ha1(user) {
                            let expected = compute_digest_response(
                                &ha1,
                                nonce,
                                nc,
                                cnonce,
                                qop,
                                method.as_str(),
                                uri,
                            );
                            if expected.eq_ignore_ascii_case(response) {
                                state.ctx.security.record_auth_success(client_ip);
                                return Ok(user.clone());
                            }
                        }
                    }
                    record_webdav_failure(state, client_ip, username);
                }
            }
            Err(digest_challenge())
        }
    }
}

fn record_webdav_failure(state: &WebDavState, client_ip: IpAddr, username: &str) {
    let banned = state
        .ctx
        .security
        .record_auth_failure(client_ip, username, ProtocolKind::WebDav);
    state.ctx.telemetry.log(
        LogLevel::Auth,
        Some(ProtocolKind::WebDav),
        Some(client_ip),
        if banned {
            format!(
                "Failed WebDAV login for '{}' — IP AUTO-BANNED for brute-force",
                username
            )
        } else {
            format!("Failed WebDAV login for '{}'", username)
        },
    );
}

fn strict_basic_challenge(wants_html: bool) -> Response {
    let mut resp = if wants_html {
        let html = r#"<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ProtoDeck — Login Diperlukan</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 16px; }
  .card { max-width: 440px; background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 24px; box-shadow: 0 12px 30px rgba(0,0,0,0.4); }
  h2 { margin-top: 0; color: #38bdf8; }
  code { background: #0f172a; padding: 2px 6px; border-radius: 4px; color: #7dd3fc; }
  p { color: #cbd5e1; line-height: 1.5; font-size: 14px; }
</style>
</head>
<body>
  <div class="card">
    <h2>Autentikasi Diperlukan (401)</h2>
    <p>Masukkan username dan password akun ProtoDeck Anda pada dialog login browser.</p>
    <p>Kredensial awal bawaan:<br>Username: <code>admin</code> &nbsp;|&nbsp; Password: <code>protodeck</code></p>
    <p style="color:#94a3b8; font-size:13px;">Tips HP Android: Jika Anda membuka dari pemindai QR bawaan yang tidak menampilkan dialog login, salin URL lalu buka di <strong>Google Chrome</strong> atau gunakan <strong>X-plore File Manager</strong>.</p>
  </div>
</body>
</html>"#;
        let mut r = (StatusCode::UNAUTHORIZED, Html(html)).into_response();
        r.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        r
    } else {
        (StatusCode::UNAUTHORIZED, "Authentication required").into_response()
    };
    resp.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_str(&format!("Basic realm=\"{}\"", WEBDAV_REALM)).unwrap(),
    );
    resp
}

fn digest_challenge() -> Response {
    let mut nonce_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = hex::encode(nonce_bytes);
    let hdr = format!(
        "Digest realm=\"{}\", qop=\"auth\", nonce=\"{}\", algorithm=MD5",
        WEBDAV_REALM, nonce
    );
    let mut resp = (StatusCode::UNAUTHORIZED, "Digest authentication required").into_response();
    resp.headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_str(&hdr).unwrap());
    resp
}

fn parse_digest_header(input: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for part in input.split(',') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            let val = v.trim().trim_matches('"').to_string();
            map.insert(k.trim().to_ascii_lowercase(), val);
        }
    }
    map
}

fn wants_html_ui(headers: &HeaderMap) -> bool {
    if let Some(accept) = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()) {
        accept.contains("text/html")
    } else {
        false
    }
}

fn strip_prefix_for_ui(raw_path: &str, prefix: &str) -> String {
    let stripped = if !prefix.is_empty() {
        raw_path.strip_prefix(prefix).unwrap_or(raw_path)
    } else {
        raw_path
    };
    let decoded = percent_decode_str(stripped).decode_utf8_lossy();
    VirtualFileSystem::normalize_virtual_path(&decoded).unwrap_or_else(|_| "/".to_string())
}

fn encode_url_path(prefix: &str, vpath: &str) -> String {
    let mut out = String::new();
    if !prefix.is_empty() {
        out.push_str(prefix);
    }
    for seg in vpath.split('/').filter(|s| !s.is_empty()) {
        out.push('/');
        out.push_str(&utf8_percent_encode(seg, PATH_SEG_ENCODE_SET).to_string());
    }
    if out.is_empty() {
        "/".to_string()
    } else {
        out
    }
}

fn render_json_listing(vpath: &str, vfs: &VirtualFileSystem) -> Response {
    let entries = match vfs.list_dir(vpath) {
        Ok(e) => e,
        Err(err) => return (StatusCode::FORBIDDEN, err.to_string()).into_response(),
    };
    let perm = if vpath == "/" {
        None
    } else {
        vfs.resolve(vpath).ok().and_then(|r| match r {
            ResolvedPath::VirtualRoot => None,
            ResolvedPath::Host { mount, .. } => Some(mount.permission),
        })
    };
    let can_upload = matches!(
        perm,
        Some(crate::config::models::MountPermission::UploadOnly)
            | Some(crate::config::models::MountPermission::ReadWrite)
    );
    let can_delete = matches!(perm, Some(crate::config::models::MountPermission::ReadWrite));

    let items: Vec<serde_json::Value> = entries
        .iter()
        .map(|e| {
            serde_json::json!({
                "name": e.name,
                "path": e.virtual_path,
                "is_dir": e.is_dir,
                "size": e.size,
                "permission": e.permission.label(),
            })
        })
        .collect();

    let payload = serde_json::json!({
        "path": vpath,
        "can_upload": can_upload,
        "can_delete": can_delete,
        "entries": items,
    });
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        payload.to_string(),
    )
        .into_response()
}

fn render_browser_ui(
    profile_name: &str,
    prefix: &str,
    vpath: &str,
    vfs: &VirtualFileSystem,
    user: &UserAccount,
) -> Response {
    let entries = match vfs.list_dir(vpath) {
        Ok(e) => e,
        Err(err) => return (StatusCode::FORBIDDEN, err.to_string()).into_response(),
    };

    let dir_perm = if vpath == "/" {
        None
    } else {
        vfs.resolve(vpath).ok().and_then(|r| match r {
            ResolvedPath::VirtualRoot => None,
            ResolvedPath::Host { mount, .. } => Some(mount.permission),
        })
    };

    let can_upload = matches!(
        dir_perm,
        Some(crate::config::models::MountPermission::UploadOnly)
            | Some(crate::config::models::MountPermission::ReadWrite)
    );
    let can_write = matches!(
        dir_perm,
        Some(crate::config::models::MountPermission::ReadWrite)
    );

    // Build interactive breadcrumbs
    let home_href = encode_url_path(prefix, "/");
    let mut breadcrumbs = format!("<a href=\"{}\">Home</a>", home_href);
    let mut acc = String::new();
    for seg in vpath.split('/').filter(|s| !s.is_empty()) {
        acc.push('/');
        acc.push_str(seg);
        let href = encode_url_path(prefix, &acc);
        breadcrumbs.push_str(&format!(
            " <span class=\"sep\">/</span> <a href=\"{}\">{}</a>",
            href,
            html_escape(seg)
        ));
    }

    // Build file/folder rows with safe data-* attributes
    let mut rows = String::new();
    if vpath != "/" {
        let parent = vpath
            .rsplit_once('/')
            .map(|(p, _)| if p.is_empty() { "/" } else { p })
            .unwrap_or("/");
        let parent_href = encode_url_path(prefix, parent);
        rows.push_str(&format!(
            "<tr class=\"parent-row\"><td><a class=\"item-link\" href=\"{}\">📁 ..</a></td><td>-</td><td>-</td><td></td></tr>",
            parent_href
        ));
    }

    for entry in &entries {
        let href = encode_url_path(prefix, &entry.virtual_path);
        let icon = if entry.is_dir { "📁" } else { "📄" };
        let size_str = if entry.is_dir {
            "-".to_string()
        } else {
            format_size(entry.size)
        };
        let escaped_name = html_escape(&entry.name);
        let name_lower = html_escape(&entry.name.to_ascii_lowercase());
        let is_dir_flag = if entry.is_dir { "1" } else { "0" };

        let mut actions = String::new();
        if !entry.is_dir {
            actions.push_str(&format!(
                "<a class=\"act\" href=\"{}\" download title=\"Unduh\">Unduh</a>",
                href
            ));
        }
        if can_write {
            actions.push_str(&format!(
                "<button type=\"button\" class=\"act btn-rename\" data-href=\"{}\" data-name=\"{}\">Ubah Nama</button>",
                href, escaped_name
            ));
            actions.push_str(&format!(
                "<button type=\"button\" class=\"act act-del btn-del\" data-href=\"{}\" data-name=\"{}\">Hapus</button>",
                href, escaped_name
            ));
        }

        let name_cell = if entry.is_dir {
            format!(
                "<a class=\"item-link\" href=\"{href}\">{icon} {name}</a>",
                href = href,
                icon = icon,
                name = escaped_name
            )
        } else {
            format!(
                "<a class=\"item-link\" href=\"{href}\" target=\"_blank\" rel=\"noopener\">{icon} {name}</a>",
                href = href,
                icon = icon,
                name = escaped_name
            )
        };

        rows.push_str(&format!(
            "<tr class=\"item-row\" data-name=\"{nl}\" data-size=\"{sz}\" data-dir=\"{df}\"><td>{nc}</td><td class=\"mono\">{ss}</td><td class=\"muted\">{perm}</td><td class=\"acts\">{acts}</td></tr>",
            nl = name_lower,
            sz = entry.size,
            df = is_dir_flag,
            nc = name_cell,
            ss = size_str,
            perm = entry.permission.label(),
            acts = actions
        ));
    }

    let base_href = encode_url_path(prefix, vpath);
    let json_href = format!("{}?json", base_href);
    let upload_toolbar = if can_upload {
        format!(
            r#"
        <div class="upload-box" id="dropzone" data-base="{base_href}">
            <div class="drop-title"><strong>Drag &amp; Drop file ke sini</strong> atau pilih file (Streaming PUT seperti Dufs — tanpa batas 2 MB)</div>
            <div class="drop-controls">
                <input type="file" id="fileInput" multiple style="display:none;">
                <button type="button" id="pickBtn" class="btn-primary">Pilih &amp; Upload File</button>
                <button type="button" id="mkdirBtn" class="btn-sec">+ Folder Baru</button>
                <button type="button" id="cancelUploadBtn" class="btn-del" style="display:none;">Batal</button>
            </div>
            <div id="queueList"></div>
        </div>
        "#,
            base_href = base_href
        )
    } else {
        r#"<div class="notice">Pilih folder virtual (misal <code>/inbox</code>) yang memiliki izin <strong>Read-Write</strong> atau <strong>Upload-Only</strong> untuk upload &amp; buat folder.</div>"#.to_string()
    };

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ProtoDeck — {title}</title>
<style>
  :root {{
    --bg: #070d1f;
    --glass: rgba(15, 24, 48, 0.58);
    --glass-strong: rgba(12, 20, 42, 0.74);
    --glass-inner: rgba(8, 13, 28, 0.56);
    --border: rgba(255, 255, 255, 0.13);
    --border-hi: rgba(125, 211, 252, 0.42);
    --spec: inset 0 1px 0 rgba(255, 255, 255, 0.16);
    --shadow: 0 16px 40px rgba(2, 6, 23, 0.48);
    --txt: #f1f5f9;
    --sub: #cbd5e1;
    --muted: #94a3b8;
    --cyan: #38bdf8;
    --indigo: #818cf8;
    --teal: #2dd4bf;
    --green: #34d399;
    --red: #f87171;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    background:
      radial-gradient(640px circle at 12% 8%, rgba(14, 165, 233, 0.24), transparent 62%),
      radial-gradient(580px circle at 88% 12%, rgba(99, 102, 241, 0.24), transparent 60%),
      radial-gradient(540px circle at 72% 88%, rgba(20, 184, 166, 0.18), transparent 60%),
      radial-gradient(480px circle at 10% 90%, rgba(168, 85, 247, 0.16), transparent 58%),
      linear-gradient(145deg, #060b1a 0%, #0b142d 50%, #091024 100%);
    background-attachment: fixed;
    color: var(--txt);
    margin: 0;
    min-height: 100vh;
    padding: 18px 14px 28px;
  }}
  .wrap {{ max-width: 1040px; margin: 0 auto; }}
  .hdr {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 14px;
    flex-wrap: wrap;
    background: var(--glass);
    backdrop-filter: blur(20px) saturate(165%);
    -webkit-backdrop-filter: blur(20px) saturate(165%);
    border: 1px solid var(--border);
    box-shadow: var(--shadow), var(--spec);
    border-radius: 18px;
    padding: 16px 20px;
    margin-bottom: 14px;
  }}
  .brand {{ display: flex; align-items: center; gap: 12px; }}
  .brand svg {{
    width: 38px;
    height: 38px;
    flex-shrink: 0;
    filter: drop-shadow(0 4px 12px rgba(56, 189, 248, 0.35));
  }}
  .crumbs {{ font-size: 13px; color: var(--muted); margin-top: 4px; word-break: break-word; }}
  .crumbs a {{ color: var(--cyan); text-decoration: none; font-weight: 500; }}
  .crumbs a:hover {{ text-decoration: underline; }}
  .crumbs .sep {{ margin: 0 5px; color: rgba(148, 163, 184, 0.55); }}
  .badge {{
    background: rgba(56, 189, 248, 0.14);
    border: 1px solid rgba(56, 189, 248, 0.45);
    color: #bae6fd;
    padding: 6px 14px;
    border-radius: 99px;
    font-size: 12px;
    font-weight: 600;
    white-space: nowrap;
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.16);
  }}
  .tools {{
    display: flex;
    gap: 10px;
    flex-wrap: wrap;
    margin-bottom: 14px;
    align-items: center;
    background: var(--glass);
    backdrop-filter: blur(18px) saturate(155%);
    -webkit-backdrop-filter: blur(18px) saturate(155%);
    border: 1px solid var(--border);
    box-shadow: var(--shadow), var(--spec);
    border-radius: 14px;
    padding: 10px 12px;
  }}
  .tools input, .tools select {{
    background: var(--glass-inner);
    border: 1px solid var(--border);
    color: var(--txt);
    padding: 9px 12px;
    border-radius: 10px;
    font-size: 13.5px;
    outline: none;
    transition: border-color 0.18s ease, box-shadow 0.18s ease;
  }}
  .tools input:focus, .tools select:focus {{
    border-color: var(--cyan);
    box-shadow: 0 0 0 3px rgba(56, 189, 248, 0.18);
  }}
  .tools input {{ flex: 1; min-width: 180px; }}
  .upload-box {{
    border: 1.5px dashed rgba(56, 189, 248, 0.52);
    background: linear-gradient(135deg, rgba(14, 165, 233, 0.11), rgba(99, 102, 241, 0.11));
    backdrop-filter: blur(18px) saturate(160%);
    -webkit-backdrop-filter: blur(18px) saturate(160%);
    box-shadow: var(--shadow), var(--spec);
    border-radius: 16px;
    padding: 16px 18px;
    margin-bottom: 14px;
    transition: background 0.18s ease, border-color 0.18s ease, transform 0.18s ease;
  }}
  .upload-box.drag {{
    background: linear-gradient(135deg, rgba(14, 165, 233, 0.28), rgba(99, 102, 241, 0.25));
    border-color: #7dd3fc;
    transform: translateY(-1px);
  }}
  .drop-title {{ font-size: 13.5px; margin-bottom: 12px; color: var(--sub); }}
  .drop-controls {{ display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }}
  button, a.act {{
    font-family: inherit;
    cursor: pointer;
    border-radius: 10px;
    font-size: 12.5px;
    font-weight: 600;
    text-decoration: none;
    display: inline-flex;
    align-items: center;
    padding: 8px 14px;
    border: 1px solid transparent;
    transition: background 0.16s ease, border-color 0.16s ease, transform 0.12s ease;
  }}
  button:active, a.act:active {{ transform: scale(0.98); }}
  .btn-primary {{
    background: linear-gradient(135deg, rgba(14, 165, 233, 0.85), rgba(99, 102, 241, 0.85));
    border-color: rgba(186, 230, 253, 0.45);
    color: #fff;
    box-shadow: 0 6px 18px rgba(14, 165, 233, 0.28), var(--spec);
  }}
  .btn-primary:hover {{
    background: linear-gradient(135deg, rgba(56, 189, 248, 0.95), rgba(129, 140, 248, 0.95));
  }}
  .btn-sec {{
    background: rgba(255, 255, 255, 0.08);
    border-color: var(--border);
    color: var(--txt);
  }}
  .btn-sec:hover {{
    background: rgba(56, 189, 248, 0.16);
    border-color: var(--border-hi);
  }}
  .btn-del {{
    background: rgba(239, 68, 68, 0.22);
    border-color: rgba(248, 113, 113, 0.45);
    color: #fecaca;
  }}
  .btn-del:hover {{ background: rgba(239, 68, 68, 0.36); color: #fff; }}
  .notice {{
    background: rgba(245, 158, 11, 0.12);
    backdrop-filter: blur(16px);
    -webkit-backdrop-filter: blur(16px);
    border: 1px solid rgba(251, 191, 36, 0.35);
    border-left: 4px solid #fbbf24;
    padding: 12px 16px;
    border-radius: 12px;
    margin-bottom: 14px;
    font-size: 13.5px;
    color: #fef3c7;
  }}
  #queueList {{ margin-top: 12px; display: flex; flex-direction: column; gap: 8px; }}
  .q-item {{
    background: var(--glass-inner);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 9px 12px;
    font-size: 12.5px;
  }}
  .q-bar {{
    background: rgba(255, 255, 255, 0.08);
    height: 7px;
    border-radius: 99px;
    overflow: hidden;
    margin-top: 6px;
  }}
  .q-fill {{
    background: linear-gradient(90deg, var(--cyan), var(--teal));
    height: 100%;
    width: 0%;
    transition: width 0.08s;
  }}
  .tbl-wrap {{
    overflow-x: auto;
    background: var(--glass);
    backdrop-filter: blur(20px) saturate(165%);
    -webkit-backdrop-filter: blur(20px) saturate(165%);
    border-radius: 18px;
    border: 1px solid var(--border);
    box-shadow: var(--shadow), var(--spec);
  }}
  table {{ width: 100%; border-collapse: collapse; min-width: 480px; }}
  th, td {{ text-align: left; padding: 12px 15px; border-bottom: 1px solid rgba(255, 255, 255, 0.08); }}
  th {{
    background: rgba(8, 13, 28, 0.45);
    color: var(--muted);
    font-size: 11.5px;
    letter-spacing: 0.04em;
    text-transform: uppercase;
  }}
  tbody tr {{ transition: background 0.14s ease; }}
  tbody tr:hover {{ background: rgba(56, 189, 248, 0.08); }}
  tr:last-child td {{ border-bottom: none; }}
  a.item-link {{ color: #e0f2fe; text-decoration: none; font-weight: 500; word-break: break-word; }}
  a.item-link:hover {{ color: var(--cyan); text-decoration: underline; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; white-space: nowrap; color: var(--sub); }}
  .muted {{ color: var(--muted); font-size: 12px; white-space: nowrap; }}
  .acts {{ text-align: right; white-space: nowrap; }}
  .act {{
    padding: 5px 10px;
    margin-left: 5px;
    background: rgba(255, 255, 255, 0.07);
    border: 1px solid var(--border);
    color: var(--txt);
    font-size: 11.5px;
    border-radius: 8px;
  }}
  .act:hover {{
    background: rgba(56, 189, 248, 0.18);
    border-color: var(--border-hi);
    color: #fff;
  }}
  .act-del {{
    color: #fca5a5;
    background: rgba(239, 68, 68, 0.12);
    border-color: rgba(248, 113, 113, 0.35);
  }}
  .act-del:hover {{
    background: rgba(239, 68, 68, 0.34);
    border-color: rgba(248, 113, 113, 0.65);
    color: #fff;
  }}
  .foot {{
    margin-top: 14px;
    color: var(--muted);
    font-size: 12px;
    display: flex;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
    padding: 0 6px;
  }}
  .foot a {{ color: var(--cyan); text-decoration: none; }}
  @media (max-width: 640px) {{
    body {{ padding: 12px 10px 24px; }}
    .hdr {{ padding: 14px; border-radius: 14px; }}
    th, td {{ padding: 10px 10px; }}
  }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <div class="brand">
      {svg_icon}
      <div>
        <div style="font-size:18px; font-weight:700;">{title}</div>
        <div class="crumbs">{breadcrumbs}</div>
      </div>
    </div>
    <span class="badge">User: {user}</span>
  </div>
  <div class="tools">
    <input type="search" id="searchBox" placeholder="Cari file atau folder...">
    <select id="sortBox">
      <option value="name">Urut: Nama</option>
      <option value="size">Urut: Ukuran</option>
    </select>
    <a class="act" href="{json_href}" target="_blank">JSON</a>
  </div>
  {upload_toolbar}
  <div class="tbl-wrap">
    <table>
      <thead><tr><th>Nama</th><th>Ukuran</th><th>Izin</th><th style="text-align:right;">Aksi</th></tr></thead>
      <tbody id="fileBody">{rows}</tbody>
    </table>
  </div>
  <div class="foot">
    <span>ProtoDeck Dufs-Style WebDAV File Manager</span>
    <span id="itemCount">{count} item</span>
  </div>
</div>
<script>
(() => {{
  const baseHref = {base_href_json};
  const bodyEl = document.getElementById('fileBody');
  const searchEl = document.getElementById('searchBox');
  const sortEl = document.getElementById('sortBox');
  const countEl = document.getElementById('itemCount');

  function applyFilterSort() {{
    const q = (searchEl.value || '').trim().toLowerCase();
    const sortBy = sortEl.value;
    const rows = Array.from(bodyEl.querySelectorAll('tr.item-row'));
    rows.sort((a, b) => {{
      const da = parseInt(a.dataset.dir || '0', 10);
      const db = parseInt(b.dataset.dir || '0', 10);
      if (da !== db) return db - da;
      if (sortBy === 'size') {{
        return parseInt(b.dataset.size || '0', 10) - parseInt(a.dataset.size || '0', 10);
      }}
      return (a.dataset.name || '').localeCompare(b.dataset.name || '');
    }});
    let visible = 0;
    for (const r of rows) {{
      const show = !q || (r.dataset.name || '').includes(q);
      r.style.display = show ? '' : 'none';
      if (show) visible++;
      bodyEl.appendChild(r);
    }}
    countEl.textContent = visible + ' item';
  }}
  searchEl.addEventListener('input', applyFilterSort);
  sortEl.addEventListener('change', applyFilterSort);

  // Per-item Rename (WebDAV MOVE) & Delete (WebDAV DELETE)
  bodyEl.addEventListener('click', async (ev) => {{
    const delBtn = ev.target.closest('.btn-del');
    if (delBtn) {{
      const href = delBtn.getAttribute('data-href');
      const name = delBtn.getAttribute('data-name');
      if (!confirm('Hapus "' + name + '"?')) return;
      const resp = await fetch(href, {{ method: 'DELETE' }});
      if (resp.ok || resp.status === 204) window.location.reload();
      else alert('Gagal hapus (' + resp.status + ')');
      return;
    }}
    const renBtn = ev.target.closest('.btn-rename');
    if (renBtn) {{
      const href = renBtn.getAttribute('data-href');
      const oldName = renBtn.getAttribute('data-name');
      const nextName = prompt('Nama baru untuk "' + oldName + '":', oldName);
      if (!nextName || nextName.trim() === '' || nextName === oldName) return;
      const prefixBase = baseHref.endsWith('/') ? baseHref : (baseHref + '/');
      const dest = window.location.origin + prefixBase + encodeURIComponent(nextName.trim());
      const resp = await fetch(href, {{
        method: 'MOVE',
        headers: {{ 'Destination': dest, 'Overwrite': 'T' }}
      }});
      if (resp.ok || resp.status === 201 || resp.status === 204) window.location.reload();
      else alert('Gagal ubah nama (' + resp.status + ')');
    }}
  }});

  // Dufs-style streaming PUT upload queue + MKCOL folder creation
  const dz = document.getElementById('dropzone');
  const fi = document.getElementById('fileInput');
  const pickBtn = document.getElementById('pickBtn');
  const mkdirBtn = document.getElementById('mkdirBtn');
  const cancelBtn = document.getElementById('cancelUploadBtn');
  const qList = document.getElementById('queueList');
  let activeXhr = null;
  let aborted = false;

  if (mkdirBtn) {{
    mkdirBtn.addEventListener('click', async () => {{
      const name = prompt('Nama folder baru:');
      if (!name || !name.trim()) return;
      const prefixBase = baseHref.endsWith('/') ? baseHref : (baseHref + '/');
      const url = prefixBase + encodeURIComponent(name.trim());
      const resp = await fetch(url, {{ method: 'MKCOL' }});
      if (resp.ok || resp.status === 201) window.location.reload();
      else alert('Gagal membuat folder (' + resp.status + ')');
    }});
  }}

  function fmtBytes(b) {{
    if (b >= 1048576) return (b / 1048576).toFixed(2) + ' MB';
    if (b >= 1024) return (b / 1024).toFixed(1) + ' KB';
    return b + ' B';
  }}

  async function uploadFiles(fileList) {{
    const files = Array.from(fileList || []);
    if (!files.length) return;
    aborted = false;
    qList.innerHTML = '';
    cancelBtn.style.display = 'inline-flex';
    const prefixBase = baseHref.endsWith('/') ? baseHref : (baseHref + '/');

    let okCount = 0;
    for (const file of files) {{
      if (aborted) break;
      const row = document.createElement('div');
      row.className = 'q-item';
      const label = document.createElement('div');
      label.textContent = 'Menyiapkan ' + file.name + '...';
      const bar = document.createElement('div');
      bar.className = 'q-bar';
      const fill = document.createElement('div');
      fill.className = 'q-fill';
      bar.appendChild(fill);
      row.appendChild(label);
      row.appendChild(bar);
      qList.appendChild(row);

      const url = prefixBase + encodeURIComponent(file.name);
      const startTime = Date.now();
      const ok = await new Promise((resolve) => {{
        const xhr = new XMLHttpRequest();
        activeXhr = xhr;
        xhr.open('PUT', url, true);
        xhr.upload.onprogress = (e) => {{
          if (e.lengthComputable) {{
            const pct = Math.round((e.loaded / e.total) * 100);
            const secs = Math.max((Date.now() - startTime) / 1000, 0.1);
            const speed = (e.loaded / 1048576) / secs;
            fill.style.width = pct + '%';
            label.textContent = file.name + ' — ' + pct + '% (' + fmtBytes(e.loaded) + ' / ' + fmtBytes(e.total) + ', ' + speed.toFixed(2) + ' MB/s)';
          }}
        }};
        xhr.onload = () => {{
          activeXhr = null;
          if (xhr.status >= 200 && xhr.status < 300) {{
            fill.style.width = '100%';
            fill.style.background = '#22c55e';
            label.textContent = 'Selesai: ' + file.name + ' (' + fmtBytes(file.size) + ')';
            resolve(true);
          }} else {{
            fill.style.background = '#ef4444';
            label.textContent = 'Gagal (' + xhr.status + '): ' + file.name;
            resolve(false);
          }}
        }};
        xhr.onerror = () => {{ activeXhr = null; fill.style.background = '#ef4444'; label.textContent = 'Koneksi putus: ' + file.name; resolve(false); }};
        xhr.onabort = () => {{ activeXhr = null; fill.style.background = '#f59e0b'; label.textContent = 'Dibatalkan: ' + file.name; resolve(false); }};
        xhr.send(file);
      }});
      if (ok) okCount++;
    }}
    cancelBtn.style.display = 'none';
    if (okCount > 0 && !aborted) {{
      setTimeout(() => window.location.reload(), 400);
    }}
  }}

  if (pickBtn && fi) {{
    pickBtn.addEventListener('click', () => fi.click());
    fi.addEventListener('change', () => uploadFiles(fi.files));
  }}
  if (cancelBtn) {{
    cancelBtn.addEventListener('click', () => {{
      aborted = true;
      if (activeXhr) activeXhr.abort();
    }});
  }}
  if (dz) {{
    ['dragenter','dragover'].forEach(ev => dz.addEventListener(ev, e => {{ e.preventDefault(); dz.classList.add('drag'); }}));
    ['dragleave','drop'].forEach(ev => dz.addEventListener(ev, e => {{ e.preventDefault(); dz.classList.remove('drag'); }}));
    dz.addEventListener('drop', e => uploadFiles(e.dataTransfer.files));
  }}
}})();
</script>
</body>
</html>"#,
        svg_icon = FAVICON_SVG,
        title = html_escape(profile_name),
        breadcrumbs = breadcrumbs,
        user = html_escape(&user.username),
        json_href = json_href,
        upload_toolbar = upload_toolbar,
        rows = rows,
        count = entries.len(),
        base_href_json = serde_json::to_string(&base_href).unwrap_or_else(|_| "\"/\"".to_string()),
    );

    Html(html).into_response()
}

async fn handle_browser_post(
    state: Arc<WebDavState>,
    vfs: Arc<VirtualFileSystem>,
    user: &UserAccount,
    vpath: &str,
    query: String,
    client_ip: IpAddr,
    session_guard: crate::core::telemetry::SessionGuard,
    req: Request,
) -> Response {
    if query.contains("action=mkdir") {
        let body_bytes = match axum::body::to_bytes(req.into_body(), 16 * 1024).await {
            Ok(b) => b,
            Err(err) => {
                return (StatusCode::BAD_REQUEST, format!("Invalid form body: {}", err))
                    .into_response();
            }
        };
        let body_str = String::from_utf8_lossy(&body_bytes);
        let folder_name = body_str
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .find(|(k, _)| *k == "name")
            .map(|(_, v)| {
                let plus_fixed = v.replace('+', " ");
                percent_decode_str(&plus_fixed).decode_utf8_lossy().trim().to_string()
            })
            .unwrap_or_default();

        if folder_name.is_empty() {
            return (StatusCode::BAD_REQUEST, "Nama folder kosong").into_response();
        }
        let target_vpath = if vpath == "/" {
            format!("/{}", folder_name)
        } else {
            format!("{}/{}", vpath.trim_end_matches('/'), folder_name)
        };
        if let Err(err) = vfs.create_dir(&target_vpath) {
            return (StatusCode::FORBIDDEN, format!("Gagal buat folder: {}", err)).into_response();
        }
        state.ctx.telemetry.log(
            LogLevel::Transfer,
            Some(ProtocolKind::WebDav),
            Some(client_ip),
            format!("Browser created folder '{}' by '{}'", target_vpath, user.username),
        );
        let redirect_to = encode_url_path(&state.prefix, vpath);
        return Response::builder()
            .status(StatusCode::SEE_OTHER)
            .header(header::LOCATION, redirect_to)
            .body(Body::empty())
            .unwrap();
    }

    use axum::extract::FromRequest;
    let mut multipart = match Multipart::from_request(req, &state).await {
        Ok(m) => m,
        Err(err) => return (StatusCode::BAD_REQUEST, format!("Invalid upload form: {}", err)).into_response(),
    };

    let mut uploaded = 0usize;
    while let Ok(Some(mut field)) = multipart.next_field().await {
        let Some(fname) = field.file_name().map(|s| s.to_string()) else {
            continue;
        };
        let clean_name = fname.rsplit(['/', '\\']).next().unwrap_or(&fname);
        let dest_vpath = if vpath == "/" {
            format!("/{}", clean_name)
        } else {
            format!("{}/{}", vpath.trim_end_matches('/'), clean_name)
        };

        let atomic = match vfs.prepare_atomic_upload(&dest_vpath) {
            Ok(a) => a,
            Err(err) => {
                return (StatusCode::FORBIDDEN, format!("Upload denied: {}", err)).into_response();
            }
        };

        session_guard.set_activity(SessionStatus::Uploading, Some(dest_vpath.clone()));
        let mut file = match tokio::fs::File::create(&atomic.temp_path).await {
            Ok(f) => f,
            Err(err) => return (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response(),
        };

        let mut total = 0u64;
        while let Ok(Some(chunk)) = field.chunk().await {
            state.limiter.consume(chunk.len()).await;
            if let Err(err) = file.write_all(&chunk).await {
                return (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response();
            }
            total += chunk.len() as u64;
            session_guard.add_upload(chunk.len() as u64);
        }
        let _ = file.flush().await;
        drop(file);

        if let Err(err) = atomic.commit() {
            return (StatusCode::FORBIDDEN, format!("Commit failed: {}", err)).into_response();
        }

        state.ctx.telemetry.log(
            LogLevel::Transfer,
            Some(ProtocolKind::WebDav),
            Some(client_ip),
            format!(
                "Browser uploaded '{}' ({}) by '{}'",
                dest_vpath,
                format_size(total),
                user.username
            ),
        );
        uploaded += 1;
    }

    let redirect_to = encode_url_path(&state.prefix, vpath);
    if uploaded == 0 {
        return (StatusCode::BAD_REQUEST, "No files received").into_response();
    }
    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, redirect_to)
        .body(Body::empty())
        .unwrap()
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn format_size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}

// ---------------------------------------------------------------------------
// dav-server GuardedFileSystem<WebDavSessionCtx> backed by VirtualFileSystem
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct DavVfs;

fn dav_path_to_vpath(path: &DavPath) -> String {
    let raw = String::from_utf8_lossy(path.as_bytes());
    let decoded = percent_decode_str(&raw).decode_utf8_lossy();
    VirtualFileSystem::normalize_virtual_path(&decoded).unwrap_or_else(|_| "/".to_string())
}

fn map_vfs_err(err: VfsError) -> FsError {
    match err {
        VfsError::NotFound(_) => FsError::NotFound,
        VfsError::AlreadyExists(_) => FsError::Exists,
        VfsError::PermissionDenied(_)
        | VfsError::TraversalBlocked(_)
        | VfsError::VirtualRootReadOnly => FsError::Forbidden,
        VfsError::InvalidPath(_) => FsError::Forbidden,
        VfsError::Io(e) => match e.kind() {
            io::ErrorKind::NotFound => FsError::NotFound,
            io::ErrorKind::PermissionDenied => FsError::Forbidden,
            io::ErrorKind::AlreadyExists => FsError::Exists,
            _ => FsError::GeneralFailure,
        },
    }
}

#[derive(Debug, Clone)]
struct ProtoDavMeta {
    len: u64,
    modified: SystemTime,
    is_dir: bool,
}

impl From<VfsEntry> for ProtoDavMeta {
    fn from(e: VfsEntry) -> Self {
        Self {
            len: e.size,
            modified: e.modified,
            is_dir: e.is_dir,
        }
    }
}

impl DavMetaData for ProtoDavMeta {
    fn len(&self) -> u64 {
        self.len
    }
    fn modified(&self) -> FsResult<SystemTime> {
        Ok(self.modified)
    }
    fn is_dir(&self) -> bool {
        self.is_dir
    }
}

struct ProtoDavDirEntry {
    name: Vec<u8>,
    meta: ProtoDavMeta,
}

impl DavDirEntry for ProtoDavDirEntry {
    fn name(&self) -> Vec<u8> {
        self.name.clone()
    }
    fn metadata(&self) -> FsFuture<'_, Box<dyn DavMetaData>> {
        let meta = self.meta.clone();
        Box::pin(future::ok(Box::new(meta) as Box<dyn DavMetaData>))
    }
}

struct ProtoDavFile {
    file: Option<std::fs::File>,
    atomic: Option<AtomicUploadTarget>,
    telemetry: TelemetryHub,
    session_id: Uuid,
    limiter: BandwidthLimiter,
    is_write: bool,
    vpath: String,
    client_ip: IpAddr,
    username: String,
    total_written: u64,
}

impl Debug for ProtoDavFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtoDavFile")
            .field("vpath", &self.vpath)
            .field("is_write", &self.is_write)
            .finish()
    }
}

impl DavFile for ProtoDavFile {
    fn metadata(&mut self) -> FsFuture<'_, Box<dyn DavMetaData>> {
        let res = match self.file.as_ref().and_then(|f| f.metadata().ok()) {
            Some(m) => Ok(Box::new(ProtoDavMeta {
                len: m.len(),
                modified: m.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                is_dir: m.is_dir(),
            }) as Box<dyn DavMetaData>),
            None => Err(FsError::NotFound),
        };
        Box::pin(future::ready(res))
    }

    fn write_buf(&mut self, mut buf: Box<dyn Buf + Send>) -> FsFuture<'_, ()> {
        let mut data = Vec::with_capacity(buf.remaining());
        while buf.has_remaining() {
            let chunk = buf.chunk();
            data.extend_from_slice(chunk);
            let n = chunk.len();
            buf.advance(n);
        }
        self.write_bytes(Bytes::from(data))
    }

    fn write_bytes(&mut self, buf: Bytes) -> FsFuture<'_, ()> {
        let len = buf.len();
        let limiter = self.limiter.clone();
        let write_res = match self.file.as_mut() {
            Some(f) => f.write_all(&buf).map_err(|_| FsError::GeneralFailure),
            None => Err(FsError::GeneralFailure),
        };
        if write_res.is_ok() {
            self.total_written += len as u64;
            self.telemetry
                .add_upload_bytes(Some(self.session_id), len as u64);
        }
        Box::pin(async move {
            write_res?;
            limiter.consume(len).await;
            Ok(())
        })
    }

    fn read_bytes(&mut self, count: usize) -> FsFuture<'_, Bytes> {
        let cap = count.min(256 * 1024);
        let mut buf = vec![0u8; cap];
        let limiter = self.limiter.clone();
        let read_res = match self.file.as_mut() {
            Some(f) => f.read(&mut buf).map_err(|_| FsError::GeneralFailure),
            None => Err(FsError::GeneralFailure),
        };
        if let Ok(n) = read_res {
            buf.truncate(n);
            self.telemetry
                .add_download_bytes(Some(self.session_id), n as u64);
            Box::pin(async move {
                limiter.consume(n).await;
                Ok(Bytes::from(buf))
            })
        } else {
            Box::pin(future::ready(Err(FsError::GeneralFailure)))
        }
    }

    fn seek(&mut self, pos: SeekFrom) -> FsFuture<'_, u64> {
        let res = match self.file.as_mut() {
            Some(f) => f.seek(pos).map_err(|_| FsError::GeneralFailure),
            None => Err(FsError::GeneralFailure),
        };
        Box::pin(future::ready(res))
    }

    fn flush(&mut self) -> FsFuture<'_, ()> {
        if let Some(mut f) = self.file.take() {
            if f.flush().is_err() {
                return Box::pin(future::ready(Err(FsError::GeneralFailure)));
            }
            if self.is_write {
                let _ = f.sync_data();
            }
            // Drop file handle BEFORE atomic rename (critical on Windows to avoid file locking!)
            drop(f);
            if let Some(atomic) = self.atomic.take() {
                if let Err(err) = atomic.commit() {
                    return Box::pin(future::ready(Err(map_vfs_err(err))));
                }
                self.telemetry.log(
                    LogLevel::Transfer,
                    Some(ProtocolKind::WebDav),
                    Some(self.client_ip),
                    format!(
                        "Uploaded '{}' ({}) by '{}'",
                        self.vpath,
                        format_size(self.total_written),
                        self.username
                    ),
                );
            }
        }
        Box::pin(future::ready(Ok(())))
    }
}

impl GuardedFileSystem<WebDavSessionCtx> for DavVfs {
    fn open<'a>(
        &'a self,
        path: &'a DavPath,
        options: OpenOptions,
        ctx: &'a WebDavSessionCtx,
    ) -> FsFuture<'a, Box<dyn DavFile>> {
        let vpath = dav_path_to_vpath(path);
        let ctx = ctx.clone();
        Box::pin(async move {
            let is_write = options.write || options.create || options.create_new || options.truncate;
            if is_write {
                if options.create_new {
                    if let Ok(ResolvedPath::Host { host_path, .. }) = ctx.vfs.resolve(&vpath) {
                        if host_path.exists() {
                            return Err(FsError::Exists);
                        }
                    }
                }
                let atomic = ctx.vfs.prepare_atomic_upload(&vpath).map_err(map_vfs_err)?;
                let file = std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&atomic.temp_path)
                    .map_err(|_| FsError::GeneralFailure)?;
                return Ok(Box::new(ProtoDavFile {
                    file: Some(file),
                    atomic: Some(atomic),
                    telemetry: ctx.telemetry,
                    session_id: ctx.session_id,
                    limiter: ctx.limiter,
                    is_write: true,
                    vpath,
                    client_ip: ctx.client_ip,
                    username: ctx.username,
                    total_written: 0,
                }) as Box<dyn DavFile>);
            }

            let resolved = ctx.vfs.authorize(&vpath, VfsOp::Read).map_err(map_vfs_err)?;
            match resolved {
                ResolvedPath::VirtualRoot => Err(FsError::Forbidden),
                ResolvedPath::Host { host_path, .. } => {
                    let file = std::fs::File::open(&host_path).map_err(|e| {
                        if e.kind() == io::ErrorKind::NotFound {
                            FsError::NotFound
                        } else {
                            FsError::Forbidden
                        }
                    })?;
                    Ok(Box::new(ProtoDavFile {
                        file: Some(file),
                        atomic: None,
                        telemetry: ctx.telemetry,
                        session_id: ctx.session_id,
                        limiter: ctx.limiter,
                        is_write: false,
                        vpath,
                        client_ip: ctx.client_ip,
                        username: ctx.username,
                        total_written: 0,
                    }) as Box<dyn DavFile>)
                }
            }
        })
    }

    fn read_dir<'a>(
        &'a self,
        path: &'a DavPath,
        _meta: ReadDirMeta,
        ctx: &'a WebDavSessionCtx,
    ) -> FsFuture<'a, FsStream<Box<dyn DavDirEntry>>> {
        let vpath = dav_path_to_vpath(path);
        let ctx = ctx.clone();
        Box::pin(async move {
            let entries = ctx.vfs.list_dir(&vpath).map_err(map_vfs_err)?;
            let items: Vec<FsResult<Box<dyn DavDirEntry>>> = entries
                .into_iter()
                .map(|e| {
                    let name = e.name.as_bytes().to_vec();
                    let meta = ProtoDavMeta::from(e);
                    Ok(Box::new(ProtoDavDirEntry { name, meta }) as Box<dyn DavDirEntry>)
                })
                .collect();
            let st: FsStream<Box<dyn DavDirEntry>> = Box::pin(stream::iter(items));
            Ok(st)
        })
    }

    fn metadata<'a>(
        &'a self,
        path: &'a DavPath,
        ctx: &'a WebDavSessionCtx,
    ) -> FsFuture<'a, Box<dyn DavMetaData>> {
        let vpath = dav_path_to_vpath(path);
        let ctx = ctx.clone();
        Box::pin(async move {
            let entry = ctx.vfs.metadata(&vpath).map_err(map_vfs_err)?;
            Ok(Box::new(ProtoDavMeta::from(entry)) as Box<dyn DavMetaData>)
        })
    }

    fn create_dir<'a>(
        &'a self,
        path: &'a DavPath,
        ctx: &'a WebDavSessionCtx,
    ) -> FsFuture<'a, ()> {
        let vpath = dav_path_to_vpath(path);
        let ctx = ctx.clone();
        Box::pin(async move { ctx.vfs.create_dir(&vpath).map_err(map_vfs_err) })
    }

    fn remove_dir<'a>(
        &'a self,
        path: &'a DavPath,
        ctx: &'a WebDavSessionCtx,
    ) -> FsFuture<'a, ()> {
        let vpath = dav_path_to_vpath(path);
        let ctx = ctx.clone();
        Box::pin(async move { ctx.vfs.remove_dir(&vpath, true).map_err(map_vfs_err) })
    }

    fn remove_file<'a>(
        &'a self,
        path: &'a DavPath,
        ctx: &'a WebDavSessionCtx,
    ) -> FsFuture<'a, ()> {
        let vpath = dav_path_to_vpath(path);
        let ctx = ctx.clone();
        Box::pin(async move { ctx.vfs.remove_file(&vpath).map_err(map_vfs_err) })
    }

    fn rename<'a>(
        &'a self,
        from: &'a DavPath,
        to: &'a DavPath,
        ctx: &'a WebDavSessionCtx,
    ) -> FsFuture<'a, ()> {
        let from_v = dav_path_to_vpath(from);
        let to_v = dav_path_to_vpath(to);
        let ctx = ctx.clone();
        Box::pin(async move { ctx.vfs.rename(&from_v, &to_v).map_err(map_vfs_err) })
    }

    fn copy<'a>(
        &'a self,
        from: &'a DavPath,
        to: &'a DavPath,
        ctx: &'a WebDavSessionCtx,
    ) -> FsFuture<'a, ()> {
        let from_v = dav_path_to_vpath(from);
        let to_v = dav_path_to_vpath(to);
        let ctx = ctx.clone();
        Box::pin(async move { ctx.vfs.copy(&from_v, &to_v).map_err(map_vfs_err) })
    }
}
