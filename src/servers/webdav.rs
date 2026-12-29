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
        WebDavAuthMode::PrefixNoAuth => {
            // Use first allowed user (or first enabled user) as VFS identity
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

    let can_upload = vpath != "/"
        && vfs
            .resolve(vpath)
            .map(|r| match r {
                ResolvedPath::VirtualRoot => false,
                ResolvedPath::Host { mount, .. } => {
                    mount.permission != crate::config::models::MountPermission::ReadOnly
                }
            })
            .unwrap_or(false);

    let mut rows = String::new();
    if vpath != "/" {
        let parent = vpath
            .rsplit_once('/')
            .map(|(p, _)| if p.is_empty() { "/" } else { p })
            .unwrap_or("/");
        let parent_href = encode_url_path(prefix, parent);
        rows.push_str(&format!(
            "<tr><td><a href=\"{}\">📁 .. (Parent)</a></td><td>-</td><td>DIR</td></tr>",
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
        let link_html = if entry.is_dir {
            format!("<a href=\"{href}\">{icon} {name}</a>", href = href, icon = icon, name = escaped_name)
        } else {
            format!(
                "<a href=\"{href}\" download>{icon} {name}</a>",
                href = href,
                icon = icon,
                name = escaped_name
            )
        };
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
            link_html,
            size_str,
            entry.permission.label()
        ));
    }

    let base_href = encode_url_path(prefix, vpath);
    let upload_url = format!("{}?action=upload", base_href);
    let mkdir_url = format!("{}?action=mkdir", base_href);
    let upload_section = if can_upload {
        format!(
            r#"
        <div class="upload-box" id="dropzone">
            <form id="uploadForm" action="{upload_url}" method="post" enctype="multipart/form-data">
                <p style="margin-top:0;"><strong>Drag &amp; Drop file ke sini</strong> atau pilih file dari HP / Komputer</p>
                <input type="file" name="file" id="fileInput" multiple required>
                <button type="submit" id="uploadBtn">Upload Sekarang</button>
            </form>
            <div id="progressWrap" style="display:none; margin-top:12px;">
                <div style="background:#0f172a; border-radius:99px; overflow:hidden; height:10px;">
                    <div id="progressBar" style="background:#38bdf8; width:0%; height:100%; transition:width 0.1s;"></div>
                </div>
                <div id="status" style="margin-top:6px; font-size:13px; color:#7dd3fc;"></div>
            </div>
        </div>
        <div class="mkdir-box">
            <form action="{mkdir_url}" method="post" style="display:flex; gap:8px; flex-wrap:wrap; align-items:center;">
                <input type="text" name="name" placeholder="Nama folder baru..." required style="flex:1; min-width:180px; background:#0f172a; border:1px solid #334155; color:#e2e8f0; padding:8px 10px; border-radius:6px;">
                <button type="submit" style="margin-top:0;">+ Buat Folder</button>
            </form>
        </div>
        "#,
            upload_url = upload_url,
            mkdir_url = mkdir_url
        )
    } else {
        r#"<div class="notice">Pilih folder virtual (misal <code>/inbox</code>) atau folder dengan izin Write/Upload untuk mengunggah file atau membuat folder.</div>"#.to_string()
    };

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ProtoDeck — {title}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 16px; }}
  .wrap {{ max-width: 900px; margin: 0 auto; }}
  .hdr {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #334155; padding-bottom: 12px; margin-bottom: 16px; gap: 12px; flex-wrap: wrap; }}
  .badge {{ background: #1e293b; border: 1px solid #38bdf8; color: #38bdf8; padding: 4px 10px; border-radius: 99px; font-size: 12px; }}
  .upload-box {{ border: 2px dashed #38bdf8; background: #1e293b; border-radius: 10px; padding: 18px; text-align: center; margin-bottom: 12px; }}
  .upload-box.drag {{ background: #0c4a6e; }}
  .mkdir-box {{ background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 12px; margin-bottom: 16px; }}
  .notice {{ background: #1e293b; border-left: 4px solid #f59e0b; padding: 12px; border-radius: 6px; margin-bottom: 16px; font-size: 14px; }}
  button {{ background: #0284c7; color: #fff; border: none; padding: 8px 16px; border-radius: 6px; cursor: pointer; font-weight: 600; margin-top: 8px; }}
  button:hover {{ background: #0369a1; }}
  button:disabled {{ opacity: 0.6; cursor: wait; }}
  table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 8px; overflow: hidden; }}
  th, td {{ text-align: left; padding: 10px 14px; border-bottom: 1px solid #334155; word-break: break-word; }}
  th {{ background: #0f172a; color: #94a3b8; font-size: 13px; }}
  a {{ color: #38bdf8; text-decoration: none; }}
  a:hover {{ text-decoration: underline; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <div>
      <h2 style="margin:0;">ProtoDeck Web Upload</h2>
      <div style="color:#94a3b8; font-size:13px;">Profile: {title} &bull; Path: <code>{path}</code></div>
    </div>
    <span class="badge">User: {user}</span>
  </div>
  {upload_section}
  <table>
    <thead><tr><th>Nama</th><th>Ukuran</th><th>Izin</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</div>
<script>
  const dz = document.getElementById('dropzone');
  const fi = document.getElementById('fileInput');
  const form = document.getElementById('uploadForm');
  const btn = document.getElementById('uploadBtn');
  const pWrap = document.getElementById('progressWrap');
  const pBar = document.getElementById('progressBar');
  const statusEl = document.getElementById('status');
  if (dz && fi) {{
    ['dragenter','dragover'].forEach(ev => dz.addEventListener(ev, e => {{ e.preventDefault(); dz.classList.add('drag'); }}));
    ['dragleave','drop'].forEach(ev => dz.addEventListener(ev, e => {{ e.preventDefault(); dz.classList.remove('drag'); }}));
    dz.addEventListener('drop', e => {{ fi.files = e.dataTransfer.files; }});
  }}
  if (form && fi) {{
    form.addEventListener('submit', e => {{
      if (!fi.files.length) return;
      e.preventDefault();
      const fd = new FormData(form);
      const xhr = new XMLHttpRequest();
      xhr.open('POST', form.action, true);
      pWrap.style.display = 'block';
      btn.disabled = true;
      xhr.upload.onprogress = ev => {{
        if (ev.lengthComputable) {{
          const pct = Math.round((ev.loaded / ev.total) * 100);
          pBar.style.width = pct + '%';
          statusEl.textContent = 'Mengunggah... ' + pct + '%';
        }}
      }};
      xhr.onload = () => {{
        if (xhr.status >= 200 && xhr.status < 400) {{
          pBar.style.width = '100%';
          statusEl.textContent = 'Upload selesai! Memuat ulang...';
          window.location.reload();
        }} else {{
          statusEl.textContent = 'Upload gagal (' + xhr.status + '): ' + xhr.responseText;
          btn.disabled = false;
        }}
      }};
      xhr.onerror = () => {{
        statusEl.textContent = 'Koneksi terputus saat mengunggah.';
        btn.disabled = false;
      }};
      xhr.send(fd);
    }});
  }}
</script>
</body>
</html>"#,
        title = html_escape(profile_name),
        path = html_escape(vpath),
        user = html_escape(&user.username),
        upload_section = upload_section,
        rows = rows,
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
