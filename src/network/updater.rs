use anyhow::{anyhow, Context, Result};
use chrono::Local;
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const GITHUB_REPO: &str = "elzerl/protodeck";
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const CARGO_TOML_RAW_URL: &str =
    "https://raw.githubusercontent.com/elzerl/protodeck/main/Cargo.toml";
pub const SHA256SUMS_RAW_URL: &str =
    "https://raw.githubusercontent.com/elzerl/protodeck/main/dist/SHA256SUMS.txt";
pub const EXE_DOWNLOAD_RAW_URL: &str =
    "https://raw.githubusercontent.com/elzerl/protodeck/main/dist/protodeck.exe";
pub const REPO_HTML_URL: &str = "https://github.com/elzerl/protodeck";

#[derive(Debug, Clone)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub download_url: String,
    pub expected_sha256: Option<String>,
    pub checked_at: String,
}

/// Parses `version = "X.Y.Z"` strictly within the `[package]` section of Cargo.toml.
pub fn parse_cargo_toml_version(toml_text: &str) -> Option<String> {
    let mut in_package = false;
    for raw_line in toml_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_package = line == "[package]";
            continue;
        }
        if in_package {
            if let Some(rest) = line.strip_prefix("version") {
                let rest = rest.trim_start();
                if let Some(val_part) = rest.strip_prefix('=') {
                    let trimmed = val_part.trim().trim_matches('"').trim_matches('\'');
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_string());
                    }
                }
            }
        }
    }
    None
}

/// Parses the 64-character SHA-256 hex digest for `protodeck.exe` from `dist/SHA256SUMS.txt`.
pub fn parse_sha256sums_for_exe(text: &str) -> Option<String> {
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let hash = parts.next()?;
        let filename = parts.next().unwrap_or("");
        let is_exe = filename.eq_ignore_ascii_case("protodeck.exe")
            || filename.ends_with("/protodeck.exe")
            || filename.ends_with("\\protodeck.exe")
            || filename.is_empty();
        if is_exe && hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

pub fn parse_semver(version: &str) -> Option<(u64, u64, u64)> {
    let clean = version
        .trim()
        .trim_start_matches('v')
        .trim_start_matches('V')
        .split(['-', '+'])
        .next()?;
    let mut parts = clean.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch))
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(c), Some(l)) => l > c,
        _ => false,
    }
}

fn cache_bust_param() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn build_http_client(timeout_secs: u64) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(format!("ProtoDeck/{}", CURRENT_VERSION))
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .context("Gagal membuat HTTP client untuk GitHub updater")
}

/// Checks `elzerl/protodeck` on GitHub (`main` branch `Cargo.toml` + `dist/SHA256SUMS.txt`)
/// without hitting the unauthenticated GitHub REST API rate limit.
pub async fn check_github_update() -> Result<UpdateCheckResult> {
    let client = build_http_client(15)?;
    let ts = cache_bust_param();

    let cargo_url = format!("{}?ts={}", CARGO_TOML_RAW_URL, ts);
    let cargo_resp = client
        .get(&cargo_url)
        .send()
        .await
        .context("Gagal terhubung ke GitHub (raw.githubusercontent.com)")?;
    if !cargo_resp.status().is_success() {
        return Err(anyhow!(
            "GitHub mengembalikan HTTP {} saat mengecek versi terbaru",
            cargo_resp.status()
        ));
    }
    let cargo_text = cargo_resp
        .text()
        .await
        .context("Gagal membaca Cargo.toml dari GitHub")?;

    let latest_version = parse_cargo_toml_version(&cargo_text)
        .ok_or_else(|| anyhow!("Tidak dapat membaca versi terbaru dari Cargo.toml GitHub"))?;

    // Best-effort fetch SHA-256 checksum for integrity verification
    let sums_url = format!("{}?ts={}", SHA256SUMS_RAW_URL, ts);
    let expected_sha256 = match client.get(&sums_url).send().await {
        Ok(resp) if resp.status().is_success() => resp
            .text()
            .await
            .ok()
            .and_then(|t| parse_sha256sums_for_exe(&t)),
        _ => None,
    };

    let update_available = is_newer_version(CURRENT_VERSION, &latest_version);

    Ok(UpdateCheckResult {
        current_version: CURRENT_VERSION.to_string(),
        latest_version,
        update_available,
        download_url: format!("{}?ts={}", EXE_DOWNLOAD_RAW_URL, ts),
        expected_sha256,
        checked_at: Local::now().format("%H:%M:%S").to_string(),
    })
}

/// Downloads the updated `protodeck.exe` with streaming progress, verifies PE header and SHA-256,
/// and stages it next to the running executable (or in temp dir if non-Windows).
pub async fn download_and_stage_update<F>(
    info: &UpdateCheckResult,
    mut on_progress: F,
) -> Result<PathBuf>
where
    F: FnMut(u64, Option<u64>),
{
    let client = build_http_client(300)?;
    let resp = client
        .get(&info.download_url)
        .send()
        .await
        .context("Gagal mengunduh update dari GitHub")?;
    if !resp.status().is_success() {
        return Err(anyhow!(
            "Unduhan update gagal (HTTP {})",
            resp.status()
        ));
    }

    let total_bytes = resp.content_length();
    let current_exe = std::env::current_exe().context("Gagal membaca lokasi executable saat ini")?;
    let stage_path = if cfg!(windows) {
        let parent = current_exe
            .parent()
            .ok_or_else(|| anyhow!("Folder executable tidak ditemukan"))?;
        parent.join("protodeck.exe.new")
    } else {
        std::env::temp_dir().join("protodeck_update.exe")
    };

    let mut file = std::fs::File::create(&stage_path).with_context(|| {
        format!(
            "Tidak dapat menulis file update ke '{}' (pastikan folder tidak read-only)",
            stage_path.display()
        )
    })?;

    let mut hasher = Sha256::new();
    let mut downloaded: u64 = 0;
    let mut header_buf = [0u8; 2];
    let mut header_filled = 0usize;
    let mut stream = resp.bytes_stream();

    while let Some(chunk_res) = stream.next().await {
        let chunk = match chunk_res {
            Ok(c) => c,
            Err(e) => {
                let _ = std::fs::remove_file(&stage_path);
                return Err(anyhow!("Koneksi terputus saat mengunduh update: {}", e));
            }
        };
        if header_filled < 2 {
            let take = (2 - header_filled).min(chunk.len());
            header_buf[header_filled..header_filled + take].copy_from_slice(&chunk[..take]);
            header_filled += take;
        }
        if let Err(e) = file.write_all(&chunk) {
            let _ = std::fs::remove_file(&stage_path);
            return Err(anyhow!("Gagal menulis file update ke disk: {}", e));
        }
        hasher.update(&chunk);
        downloaded += chunk.len() as u64;
        on_progress(downloaded, total_bytes);
    }

    file.flush()?;
    drop(file);

    if downloaded < 256 * 1024 || &header_buf != b"MZ" {
        let _ = std::fs::remove_file(&stage_path);
        return Err(anyhow!(
            "File update tidak valid (bukan binary Windows PE atau ukuran terlalu kecil)"
        ));
    }

    if let Some(expected) = &info.expected_sha256 {
        let actual = hex::encode(hasher.finalize());
        if !actual.eq_ignore_ascii_case(expected) {
            let _ = std::fs::remove_file(&stage_path);
            return Err(anyhow!(
                "Checksum SHA-256 tidak cocok! Unduhan dibatalkan demi keamanan (expected {}..., got {}...)",
                &expected[..12.min(expected.len())],
                &actual[..12.min(actual.len())]
            ));
        }
    }

    Ok(stage_path)
}

/// Builds a self-deleting Windows `.cmd` helper script that waits for the current ProtoDeck PID
/// to exit, atomically swaps the new executable in place, updates the Windows Control Panel
/// Uninstall `DisplayVersion` if installed via Setup, and relaunches ProtoDeck automatically.
pub fn build_windows_swap_script(
    pid: u32,
    staged_exe: &Path,
    target_exe: &Path,
    new_version: &str,
) -> String {
    let staged = staged_exe.to_string_lossy().replace('"', "");
    let target = target_exe.to_string_lossy().replace('"', "");
    let clean_ver: String = new_version
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    let lines = vec![
        "@echo off".to_string(),
        "setlocal".to_string(),
        format!("set \"PID={}\"", pid),
        format!("set \"STAGED={}\"", staged),
        format!("set \"TARGET={}\"", target),
        "set /a TRIES=0".to_string(),
        ":wait_exit".to_string(),
        "tasklist /FI \"PID eq %PID%\" 2>nul | find \"%PID%\" >nul".to_string(),
        "if not errorlevel 1 (".to_string(),
        "  set /a TRIES+=1".to_string(),
        "  if %TRIES% LSS 20 (".to_string(),
        "    ping -n 2 127.0.0.1 >nul".to_string(),
        "    goto wait_exit".to_string(),
        "  )".to_string(),
        ")".to_string(),
        "set /a MOVES=0".to_string(),
        ":try_move".to_string(),
        "move /Y \"%STAGED%\" \"%TARGET%\" >nul 2>&1".to_string(),
        "if errorlevel 1 (".to_string(),
        "  set /a MOVES+=1".to_string(),
        "  if %MOVES% LSS 15 (".to_string(),
        "    ping -n 2 127.0.0.1 >nul".to_string(),
        "    goto try_move".to_string(),
        "  )".to_string(),
        "  goto cleanup".to_string(),
        ")".to_string(),
        format!(
            "reg query \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\ProtoDeck\" >nul 2>&1 && reg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\ProtoDeck\" /v DisplayVersion /t REG_SZ /d \"{}\" /f >nul 2>&1",
            clean_ver
        ),
        "start \"\" \"%TARGET%\"".to_string(),
        ":cleanup".to_string(),
        "del \"%~f0\" >nul 2>&1".to_string(),
    ];
    format!("{}\r\n", lines.join("\r\n"))
}

/// Launches the detached Windows swap-and-relaunch script for the staged binary.
pub fn launch_windows_self_replace(staged_exe: &Path, new_version: &str) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let current_exe =
            std::env::current_exe().context("Gagal membaca lokasi executable saat ini")?;
        let pid = std::process::id();
        let script_path =
            std::env::temp_dir().join(format!("protodeck_updater_{}.cmd", pid));
        let script = build_windows_swap_script(pid, staged_exe, &current_exe, new_version);
        std::fs::write(&script_path, script.as_bytes())
            .context("Gagal membuat skrip updater sementara")?;

        let comspec = std::env::var("ComSpec").unwrap_or_else(|_| "cmd.exe".to_string());
        std::process::Command::new(comspec)
            .args(["/C", &script_path.to_string_lossy()])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .context("Gagal menjalankan skrip auto-update Windows")?;

        Ok(())
    }

    #[cfg(not(windows))]
    {
        let _ = new_version;
        Err(anyhow!(
            "Auto-replace binary hanya aktif di Windows. File terverifikasi tersimpan di: {}",
            staged_exe.display()
        ))
    }
}
