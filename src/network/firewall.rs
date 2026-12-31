use anyhow::Result;
use std::path::Path;

use crate::config::models::ServerProfile;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirewallRuleStatus {
    ConfiguredAnyIp,
    ConfiguredRestricted,
    Missing,
    NonWindowsPlatform,
    Error(String),
}

impl FirewallRuleStatus {
    pub fn label(&self) -> String {
        match self {
            FirewallRuleStatus::ConfiguredAnyIp => "OK (Any IP / Cross-Gateway)".to_string(),
            FirewallRuleStatus::ConfiguredRestricted => {
                "Restricted (Local Subnet Only)".to_string()
            }
            FirewallRuleStatus::Missing => "Rule Not Found".to_string(),
            FirewallRuleStatus::NonWindowsPlatform => "Linux/macOS Mode (Windows N/A)".to_string(),
            FirewallRuleStatus::Error(e) => format!("Check Error: {}", e),
        }
    }

    pub fn is_ok(&self) -> bool {
        matches!(self, FirewallRuleStatus::ConfiguredAnyIp)
    }
}

#[derive(Debug, Clone, Default)]
pub struct ParsedFirewallRule {
    pub name: String,
    pub enabled: bool,
    pub direction_in: bool,
    pub action_allow: bool,
    pub action_block: bool,
    pub protocol: String,
    pub local_port: String,
    pub remote_ip: String,
    pub program: String,
    pub profiles: String,
}

#[derive(Debug, Clone)]
pub struct FirewallEval {
    pub status: FirewallRuleStatus,
    pub has_blocking_app_rule: bool,
    pub matched_rule_summary: Option<String>,
}

pub const APP_INBOUND_RULE_NAME: &str = "ProtoDeck-App-Inbound";
const LEGACY_APP_INBOUND_RULE_NAME: &str = "ProtoDeck - App Inbound";

/// Safe ASCII rule name without spaces or parentheses for reliable `netsh` handling.
pub fn rule_name_for_profile(profile: &ServerProfile) -> String {
    let proto_clean = profile.protocol.label().replace('/', "-");
    format!("ProtoDeck-{}-{}", proto_clean, profile.port)
}

fn legacy_rule_name_for_profile(profile: &ServerProfile) -> String {
    let clean_name: String = profile
        .name
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == ' ' || *c == '-' || *c == '_')
        .collect();
    format!(
        "ProtoDeck - {} ({} {})",
        clean_name.trim(),
        profile.protocol.label(),
        profile.port
    )
}

/// Build the clean `netsh` command string that opens cross-gateway (`remoteip=any`) inbound TCP access.
pub fn build_netsh_add_command(profile: &ServerProfile) -> String {
    let rule_name = rule_name_for_profile(profile);
    let ports = profile.firewall_ports_spec();
    format!(
        "netsh advfirewall firewall delete rule name=\"{rule}\" >nul 2>&1 & netsh advfirewall firewall add rule name=\"{rule}\" dir=in action=allow protocol=TCP localport={ports} remoteip=any profile=any enable=yes edge=yes",
        rule = rule_name,
        ports = ports
    )
}

pub fn build_netsh_delete_command(profile: &ServerProfile) -> String {
    let rule_name = rule_name_for_profile(profile);
    format!(
        "netsh advfirewall firewall delete rule name=\"{}\"",
        rule_name
    )
}

/// Copy-pasteable commands for running manually inside an Administrator Command Prompt.
pub fn build_manual_admin_commands(profile: &ServerProfile, exe_path: Option<&Path>) -> String {
    let rule_name = rule_name_for_profile(profile);
    let ports = profile.firewall_ports_spec();
    let mut lines = Vec::new();
    if let Some(exe) = exe_path {
        let exe_s = exe.to_string_lossy();
        lines.push(format!(
            "netsh advfirewall firewall delete rule name=all program=\"{}\"",
            exe_s
        ));
        lines.push(format!(
            "netsh advfirewall firewall delete rule name=\"{}\"",
            APP_INBOUND_RULE_NAME
        ));
        lines.push(format!(
            "netsh advfirewall firewall add rule name=\"{}\" dir=in action=allow program=\"{}\" enable=yes profile=any remoteip=any edge=yes",
            APP_INBOUND_RULE_NAME, exe_s
        ));
    }
    lines.push(format!(
        "netsh advfirewall firewall delete rule name=\"{}\"",
        rule_name
    ));
    lines.push(format!(
        "netsh advfirewall firewall add rule name=\"{}\" dir=in action=allow protocol=TCP localport={} enable=yes profile=any remoteip=any edge=yes",
        rule_name, ports
    ));
    lines.join("\r\n")
}

/// Build a native CRLF `.cmd` script using only `%SystemRoot%\System32\netsh.exe` (never PowerShell).
pub fn build_firewall_cmd_script(
    profile: &ServerProfile,
    exe_path: Option<&Path>,
    log_path: &Path,
) -> String {
    let rule_name = rule_name_for_profile(profile);
    let legacy_rule = legacy_rule_name_for_profile(profile);
    let ports = profile.firewall_ports_spec();
    let log_s = log_path.to_string_lossy();

    let mut lines = vec![
        "@echo off".to_string(),
        "setlocal".to_string(),
        "set \"NETSH=%SystemRoot%\\System32\\netsh.exe\"".to_string(),
        format!("type nul > \"{}\"", log_s),
    ];

    if let Some(exe) = exe_path {
        let exe_s = exe.to_string_lossy();
        lines.push(format!(
            "\"%NETSH%\" advfirewall firewall delete rule name=all program=\"{}\" >> \"{}\" 2>&1",
            exe_s, log_s
        ));
        lines.push(format!(
            "\"%NETSH%\" advfirewall firewall delete rule name=\"{}\" >> \"{}\" 2>&1",
            APP_INBOUND_RULE_NAME, log_s
        ));
        lines.push(format!(
            "\"%NETSH%\" advfirewall firewall delete rule name=\"{}\" >> \"{}\" 2>&1",
            LEGACY_APP_INBOUND_RULE_NAME, log_s
        ));
        lines.push(format!(
            "\"%NETSH%\" advfirewall firewall add rule name=\"{}\" dir=in action=allow program=\"{}\" enable=yes profile=any remoteip=any edge=yes >> \"{}\" 2>&1",
            APP_INBOUND_RULE_NAME, exe_s, log_s
        ));
    }

    lines.push(format!(
        "\"%NETSH%\" advfirewall firewall delete rule name=\"{}\" >> \"{}\" 2>&1",
        rule_name, log_s
    ));
    if legacy_rule != rule_name {
        lines.push(format!(
            "\"%NETSH%\" advfirewall firewall delete rule name=\"{}\" >> \"{}\" 2>&1",
            legacy_rule, log_s
        ));
    }
    lines.push(format!(
        "\"%NETSH%\" advfirewall firewall add rule name=\"{}\" dir=in action=allow protocol=TCP localport={} enable=yes profile=any remoteip=any edge=yes >> \"{}\" 2>&1",
        rule_name, ports, log_s
    ));
    lines.push("set \"RC=%ERRORLEVEL%\"".to_string());
    lines.push("exit /b %RC%".to_string());

    let mut script = lines.join("\r\n");
    script.push_str("\r\n");
    script
}

pub fn build_firewall_delete_cmd_script(profile: &ServerProfile, log_path: &Path) -> String {
    let rule_name = rule_name_for_profile(profile);
    let legacy_rule = legacy_rule_name_for_profile(profile);
    let log_s = log_path.to_string_lossy();
    let mut lines = vec![
        "@echo off".to_string(),
        "setlocal".to_string(),
        "set \"NETSH=%SystemRoot%\\System32\\netsh.exe\"".to_string(),
        format!("type nul > \"{}\"", log_s),
        format!(
            "\"%NETSH%\" advfirewall firewall delete rule name=\"{}\" >> \"{}\" 2>&1",
            rule_name, log_s
        ),
    ];
    if legacy_rule != rule_name {
        lines.push(format!(
            "\"%NETSH%\" advfirewall firewall delete rule name=\"{}\" >> \"{}\" 2>&1",
            legacy_rule, log_s
        ));
    }
    lines.push("exit /b 0".to_string());
    let mut script = lines.join("\r\n");
    script.push_str("\r\n");
    script
}

/// Parse output of `netsh advfirewall firewall show rule name=all dir=in verbose`.
/// Supports English and Indonesian/common Windows labels.
pub fn parse_netsh_rules(output: &str) -> Vec<ParsedFirewallRule> {
    let mut rules = Vec::new();
    let mut cur: Option<ParsedFirewallRule> = None;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            if let Some(r) = cur.take() {
                if !r.name.is_empty() {
                    rules.push(r);
                }
            }
            continue;
        }
        // Skip dashed separator lines
        if line.chars().all(|c| c == '-' || c == '=' || c == ' ') {
            continue;
        }
        let Some((key_raw, val_raw)) = line.split_once(':') else {
            continue;
        };
        let key = key_raw.trim().to_ascii_lowercase();
        let val = val_raw.trim();

        let is_header_key = matches!(
            key.as_str(),
            "rule name" | "nama aturan" | "regelnname" | "nom de la règle"
        );
        if is_header_key {
            if let Some(prev) = cur.take() {
                if !prev.name.is_empty() {
                    rules.push(prev);
                }
            }
            let mut r = ParsedFirewallRule::default();
            r.name = val.to_string();
            cur = Some(r);
            continue;
        }

        let Some(ref mut r) = cur else {
            continue;
        };
        let val_lower = val.to_ascii_lowercase();
        match key.as_str() {
            "enabled" | "diaktifkan" | "aktif" => {
                r.enabled = matches!(val_lower.as_str(), "yes" | "ya" | "true" | "aktif" | "ja" | "oui");
            }
            "direction" | "arah" => {
                r.direction_in = matches!(val_lower.as_str(), "in" | "masuk" | "inbound" | "eingehend" | "entrant");
            }
            "action" | "tindakan" => {
                r.action_allow = val_lower.contains("allow") || val_lower.contains("izinkan") || val_lower.contains("zulassen");
                r.action_block = val_lower.contains("block") || val_lower.contains("blokir") || val_lower.contains("blockieren");
            }
            "protocol" | "protokol" => {
                r.protocol = val.to_string();
            }
            "localport" | "local port" | "port lokal" => {
                r.local_port = val.to_string();
            }
            "remoteip" | "remote ip" | "ip jarak jauh" => {
                r.remote_ip = val.to_string();
            }
            "program" => {
                r.program = val.to_string();
            }
            "profiles" | "profil" => {
                r.profiles = val.to_string();
            }
            _ => {}
        }
    }

    if let Some(r) = cur.take() {
        if !r.name.is_empty() {
            rules.push(r);
        }
    }

    rules
}

/// Check whether a `netsh` LocalPort field matches `port` (supports Any, *, single, comma list, and ranges).
pub fn port_spec_matches(spec: &str, port: u16) -> bool {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return false;
    }
    for token in trimmed.split(',') {
        let t = token.trim().to_ascii_lowercase();
        if t == "any" || t == "semua" || t == "*" {
            return true;
        }
        if let Some((start_s, end_s)) = t.split_once('-') {
            if let (Ok(start), Ok(end)) = (start_s.trim().parse::<u16>(), end_s.trim().parse::<u16>())
            {
                let lo = start.min(end);
                let hi = start.max(end);
                if (lo..=hi).contains(&port) {
                    return true;
                }
            }
        } else if let Ok(single) = t.parse::<u16>() {
            if single == port {
                return true;
            }
        }
    }
    false
}

/// Check whether a `netsh` RemoteIP field allows cross-gateway traffic (`Any`, not `LocalSubnet`).
pub fn remote_ip_is_any(remote_ip: &str) -> bool {
    for token in remote_ip.split(',') {
        let t = token.trim().to_ascii_lowercase();
        if matches!(
            t.as_str(),
            "any" | "semua" | "*" | "0.0.0.0-255.255.255.255" | "0.0.0.0/0" | "::/0"
        ) {
            return true;
        }
    }
    false
}

fn protocol_matches_tcp(protocol: &str) -> bool {
    let p = protocol.trim().to_ascii_lowercase();
    p == "tcp" || p == "any" || p == "semua" || p == "*" || p == "6"
}

fn paths_eq_win(a: &str, b: &str) -> bool {
    let na = a.trim().trim_matches('"').replace('/', "\\").to_ascii_lowercase();
    let nb = b.trim().trim_matches('"').replace('/', "\\").to_ascii_lowercase();
    !na.is_empty() && !nb.is_empty() && na == nb
}

/// Evaluate parsed `netsh` inbound rules against a ProtoDeck profile and executable path.
pub fn evaluate_profile_firewall(
    rules: &[ParsedFirewallRule],
    rule_name: &str,
    port: u16,
    exe_path: Option<&Path>,
) -> FirewallEval {
    let exe_str = exe_path.map(|p| p.to_string_lossy().to_string());
    // Pre-scan ALL rules first so an inbound Block rule later in the list is never missed.
    let has_blocking_app_rule = rules.iter().any(|r| {
        if !r.enabled || !r.direction_in || !r.action_block {
            return false;
        }
        let matches_exe = exe_str
            .as_deref()
            .map(|e| paths_eq_win(&r.program, e))
            .unwrap_or(false);
        let matches_port = protocol_matches_tcp(&r.protocol)
            && port_spec_matches(&r.local_port, port)
            && !r.local_port.eq_ignore_ascii_case("any")
            && r.local_port.trim() != "*";
        matches_exe || matches_port
    });
    let mut found_restricted: Option<String> = None;

    for r in rules {
        if !r.enabled || !r.direction_in || !r.action_allow {
            continue;
        }

        let matches_exe = exe_str
            .as_deref()
            .map(|e| paths_eq_win(&r.program, e))
            .unwrap_or(false);
        let matches_port = protocol_matches_tcp(&r.protocol) && port_spec_matches(&r.local_port, port);
        let matches_name = r.name.eq_ignore_ascii_case(rule_name);

        // 1. Allow rule matching rule name OR TCP port (even if created manually with a custom name)
        if matches_name || matches_port {
            let is_port_specific = !r.local_port.trim().is_empty()
                && !r.local_port.eq_ignore_ascii_case("any")
                && r.local_port.trim() != "*";
            if matches_name || is_port_specific || matches_exe {
                let summary = format!(
                    "Rule '{}' (Port: {}, RemoteIP: {})",
                    r.name, r.local_port, r.remote_ip
                );
                if remote_ip_is_any(&r.remote_ip) {
                    return FirewallEval {
                        status: FirewallRuleStatus::ConfiguredAnyIp,
                        has_blocking_app_rule,
                        matched_rule_summary: Some(summary),
                    };
                } else if found_restricted.is_none() {
                    found_restricted = Some(summary);
                }
            }
        }

        // 2. Allow rule specifically targeting exe_path (protocol Any/TCP, local port Any/matching)
        if matches_exe && protocol_matches_tcp(&r.protocol) && port_spec_matches(&r.local_port, port)
        {
            let summary = format!(
                "App rule '{}' (RemoteIP: {})",
                r.name, r.remote_ip
            );
            if remote_ip_is_any(&r.remote_ip) {
                return FirewallEval {
                    status: FirewallRuleStatus::ConfiguredAnyIp,
                    has_blocking_app_rule,
                    matched_rule_summary: Some(summary),
                };
            } else if found_restricted.is_none() {
                found_restricted = Some(summary);
            }
        }
    }

    if let Some(summary) = found_restricted {
        FirewallEval {
            status: FirewallRuleStatus::ConfiguredRestricted,
            has_blocking_app_rule,
            matched_rule_summary: Some(summary),
        }
    } else {
        FirewallEval {
            status: FirewallRuleStatus::Missing,
            has_blocking_app_rule,
            matched_rule_summary: None,
        }
    }
}

#[cfg(windows)]
fn run_netsh_show_all_inbound() -> std::io::Result<String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let netsh_path = format!(r"{}\System32\netsh.exe", sys_root.trim_end_matches('\\'));
    let out = Command::new(netsh_path)
        .args([
            "advfirewall",
            "firewall",
            "show",
            "rule",
            "name=all",
            "dir=in",
            "verbose",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(windows)]
pub fn inspect_profile_firewall(profile: &ServerProfile) -> FirewallEval {
    match run_netsh_show_all_inbound() {
        Ok(stdout) => {
            let rules = parse_netsh_rules(&stdout);
            let exe = std::env::current_exe().ok();
            let rule_name = rule_name_for_profile(profile);
            evaluate_profile_firewall(&rules, &rule_name, profile.port, exe.as_deref())
        }
        Err(e) => FirewallEval {
            status: FirewallRuleStatus::Error(e.to_string()),
            has_blocking_app_rule: false,
            matched_rule_summary: None,
        },
    }
}

#[cfg(not(windows))]
pub fn inspect_profile_firewall(_profile: &ServerProfile) -> FirewallEval {
    FirewallEval {
        status: FirewallRuleStatus::NonWindowsPlatform,
        has_blocking_app_rule: false,
        matched_rule_summary: None,
    }
}

pub fn check_profile_firewall_rule(profile: &ServerProfile) -> FirewallRuleStatus {
    inspect_profile_firewall(profile).status
}

#[cfg(windows)]
pub fn has_blocking_app_firewall_rule() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let Ok(stdout) = run_netsh_show_all_inbound() else {
        return false;
    };
    let rules = parse_netsh_rules(&stdout);
    let exe_s = exe.to_string_lossy();
    rules
        .iter()
        .any(|r| r.enabled && r.direction_in && r.action_block && paths_eq_win(&r.program, &exe_s))
}

#[cfg(not(windows))]
pub fn has_blocking_app_firewall_rule() -> bool {
    false
}

/// Placeholder kept fast/safe without spawning PowerShell (returns empty on office/restricted hosts).
pub fn get_windows_network_profiles() -> Vec<(String, String)> {
    Vec::new()
}

/// Applies native `netsh.exe` cross-gateway rules via COM-initialized `ShellExecuteExW("runas")`
/// running a temporary `.cmd` script (zero PowerShell dependency).
#[cfg(windows)]
pub fn apply_cross_gateway_firewall_rule(profile: &ServerProfile) -> Result<String> {
    let exe_path = std::env::current_exe().ok();
    let id = uuid::Uuid::new_v4().simple().to_string();
    let script_path = std::env::temp_dir().join(format!("protodeck_fw_{}.cmd", id));
    let log_path = std::env::temp_dir().join(format!("protodeck_fw_{}.log", id));
    let script = build_firewall_cmd_script(profile, exe_path.as_deref(), &log_path);
    run_elevated_cmd_script(&script_path, &log_path, &script)?;
    Ok(format!(
        "Aturan Firewall netsh berhasil diterapkan untuk TCP {} (remoteip=any, profile=any, edge=yes).",
        profile.firewall_ports_spec()
    ))
}

#[cfg(not(windows))]
pub fn apply_cross_gateway_firewall_rule(profile: &ServerProfile) -> Result<String> {
    let cmd = build_netsh_add_command(profile);
    Ok(format!(
        "Windows Firewall UAC only applies on Windows. Command preview:\n{}",
        cmd
    ))
}

#[cfg(windows)]
pub fn remove_profile_firewall_rule(profile: &ServerProfile) -> Result<String> {
    let id = uuid::Uuid::new_v4().simple().to_string();
    let script_path = std::env::temp_dir().join(format!("protodeck_fw_del_{}.cmd", id));
    let log_path = std::env::temp_dir().join(format!("protodeck_fw_del_{}.log", id));
    let script = build_firewall_delete_cmd_script(profile, &log_path);
    run_elevated_cmd_script(&script_path, &log_path, &script)?;
    Ok(format!(
        "Aturan Firewall '{}' berhasil dihapus.",
        rule_name_for_profile(profile)
    ))
}

#[cfg(not(windows))]
pub fn remove_profile_firewall_rule(profile: &ServerProfile) -> Result<String> {
    Ok(format!(
        "Windows Firewall removal preview:\n{}",
        build_netsh_delete_command(profile)
    ))
}

#[cfg(windows)]
fn run_elevated_cmd_script(script_path: &Path, log_path: &Path, script: &str) -> Result<()> {
    use std::ffi::OsStr;
    use std::fs;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Com::{
        CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
    };
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fs::write(script_path, script.as_bytes())?;

    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let cmd_exe = format!(r"{}\System32\cmd.exe", sys_root.trim_end_matches('\\'));
    let params_str = format!("/C \"{}\"", script_path.to_string_lossy());

    let verb = to_wide("runas");
    let file = to_wide(&cmd_exe);
    let params = to_wide(&params_str);

    // Initialize COM on worker thread so ShellExecuteExW("runas") works reliably on Windows 11.
    let hr = unsafe {
        CoInitializeEx(
            std::ptr::null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        )
    };

    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = params.as_ptr();
    info.nShow = SW_HIDE;

    let ok = unsafe { ShellExecuteExW(&mut info) };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        if hr >= 0 {
            unsafe { CoUninitialize() };
        }
        let _ = fs::remove_file(script_path);
        let _ = fs::remove_file(log_path);
        anyhow::bail!("UAC dibatalkan atau gagal diluncurkan ({})", err);
    }

    let mut exit_code: u32 = 1;
    let mut wait_res: u32 = 0;
    let mut got_code: i32 = 1;
    if !info.hProcess.is_null() {
        wait_res = unsafe { WaitForSingleObject(info.hProcess, 60_000) };
        got_code = unsafe { GetExitCodeProcess(info.hProcess, &mut exit_code) };
        unsafe {
            CloseHandle(info.hProcess);
        }
    } else {
        exit_code = 0;
    }

    if hr >= 0 {
        unsafe { CoUninitialize() };
    }

    let log_excerpt = fs::read_to_string(log_path)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(6)
        .collect::<Vec<_>>()
        .join(" | ");

    let _ = fs::remove_file(script_path);
    let _ = fs::remove_file(log_path);

    // WAIT_OBJECT_0 == 0
    if wait_res != 0 {
        anyhow::bail!("Timeout menunggu perintah netsh (kode wait {})", wait_res);
    }
    if got_code == 0 || exit_code != 0 {
        let detail = if log_excerpt.is_empty() {
            "tidak ada output error".to_string()
        } else {
            log_excerpt
        };
        anyhow::bail!("Perintah netsh gagal (exit {}): {}", exit_code, detail);
    }

    Ok(())
}

/// Opens a URL in the user's default system browser.
#[cfg(windows)]
pub fn open_url_in_browser(url: &str) -> Result<()> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    let verb = to_wide("open");
    let target = to_wide(url);
    let res = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if (res as isize) <= 32 {
        anyhow::bail!("Failed to open browser (code {})", res as isize);
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn open_url_in_browser(url: &str) -> Result<()> {
    let _ = std::process::Command::new("xdg-open").arg(url).spawn()?;
    Ok(())
}

/// Builds the exact command line written to `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
/// Strips any `\\?\` extended prefix that Windows Explorer's Run key launcher cannot execute.
pub fn build_windows_startup_command(exe_path: &Path, start_minimized: bool) -> String {
    let raw = exe_path.to_string_lossy();
    let clean = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    if start_minimized {
        format!("\"{}\" --minimized", clean)
    } else {
        format!("\"{}\"", clean)
    }
}

/// Extracts the executable path portion from a Windows Run registry command string.
pub fn extract_exe_from_startup_cmd(cmd: &str) -> String {
    let trimmed = cmd.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        if let Some((quoted, _)) = rest.split_once('"') {
            return quoted.to_string();
        }
    }
    trimmed
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_string()
}

#[derive(Debug, Clone, Default)]
pub struct WindowsStartupStatus {
    pub supported: bool,
    pub registered: bool,
    pub command: Option<String>,
    pub path_matches_current_exe: bool,
    pub disabled_by_task_manager: bool,
}

impl WindowsStartupStatus {
    pub fn summary(&self) -> String {
        if !self.supported {
            return "Windows Startup hanya aktif di Windows.".to_string();
        }
        if !self.registered {
            return "Belum terdaftar di Windows Startup Registry.".to_string();
        }
        if self.disabled_by_task_manager {
            return "Terdaftar, tetapi DINONAKTIFKAN di Windows Task Manager (Startup Apps) — klik 'Perbaiki / Sinkronkan' untuk mengaktifkan kembali.".to_string();
        }
        if !self.path_matches_current_exe {
            return format!(
                "Path Startup lama tidak cocok ({}) — klik 'Perbaiki / Sinkronkan'.",
                self.command.as_deref().unwrap_or("-")
            );
        }
        format!(
            "Aktif di Windows Startup: {}",
            self.command.as_deref().unwrap_or("-")
        )
    }
}

/// Inspects both `HKCU\...\Run\ProtoDeck` and Windows 11 `Explorer\StartupApproved\Run\ProtoDeck`.
#[cfg(windows)]
pub fn inspect_windows_auto_start() -> WindowsStartupStatus {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE,
        REG_BINARY, REG_SZ,
    };

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    let mut status = WindowsStartupStatus {
        supported: true,
        ..Default::default()
    };

    let run_subkey = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Run");
    let value_name = to_wide("ProtoDeck");
    let mut hkey: HKEY = std::ptr::null_mut();

    let open_res = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            run_subkey.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut hkey,
        )
    };
    if open_res == 0 {
        let mut reg_type: u32 = 0;
        let mut buf_bytes: u32 = 0;
        let q1 = unsafe {
            RegQueryValueExW(
                hkey,
                value_name.as_ptr(),
                std::ptr::null_mut(),
                &mut reg_type,
                std::ptr::null_mut(),
                &mut buf_bytes,
            )
        };
        if q1 == 0 && reg_type == REG_SZ && buf_bytes >= 2 {
            let mut raw = vec![0u8; buf_bytes as usize];
            let q2 = unsafe {
                RegQueryValueExW(
                    hkey,
                    value_name.as_ptr(),
                    std::ptr::null_mut(),
                    &mut reg_type,
                    raw.as_mut_ptr(),
                    &mut buf_bytes,
                )
            };
            if q2 == 0 {
                let u16s: Vec<u16> = raw
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .take_while(|&w| w != 0)
                    .collect();
                let cmd = String::from_utf16_lossy(&u16s);
                if !cmd.trim().is_empty() {
                    status.registered = true;
                    let reg_exe = extract_exe_from_startup_cmd(&cmd);
                    if let Ok(cur_exe) = std::env::current_exe() {
                        let cur_s = cur_exe.to_string_lossy();
                        let cur_clean = cur_s.strip_prefix(r"\\?\").unwrap_or(&cur_s);
                        status.path_matches_current_exe = paths_eq_win(&reg_exe, cur_clean);
                    }
                    status.command = Some(cmd);
                }
            }
        }
        unsafe {
            RegCloseKey(hkey);
        }
    }

    // Check Windows 10/11 Task Manager StartupApproved flag (byte 0: 0x02/0x06 = enabled, odd/0x03 = disabled)
    let appr_subkey =
        to_wide(r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run");
    let mut appr_key: HKEY = std::ptr::null_mut();
    let open_appr = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            appr_subkey.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut appr_key,
        )
    };
    if open_appr == 0 {
        let mut reg_type: u32 = 0;
        let mut data = [0u8; 32];
        let mut len = data.len() as u32;
        let q = unsafe {
            RegQueryValueExW(
                appr_key,
                value_name.as_ptr(),
                std::ptr::null_mut(),
                &mut reg_type,
                data.as_mut_ptr(),
                &mut len,
            )
        };
        if q == 0 && reg_type == REG_BINARY && len >= 1 {
            // In Windows StartupApproved, even low bits (0x02, 0x06) mean enabled; odd (0x03, 0x01) mean disabled.
            if data[0] % 2 == 1 {
                status.disabled_by_task_manager = true;
            }
        }
        unsafe {
            RegCloseKey(appr_key);
        }
    }

    status
}

#[cfg(not(windows))]
pub fn inspect_windows_auto_start() -> WindowsStartupStatus {
    WindowsStartupStatus::default()
}

/// Register or unregister ProtoDeck in Windows Startup (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`)
/// and ensures Windows 11 `Explorer\StartupApproved\Run` approves auto-launch.
#[cfg(windows)]
pub fn set_windows_auto_start(enable: bool, start_minimized: bool) -> Result<String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_SET_VALUE, REG_BINARY, REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    let subkey = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Run");
    let value_name = to_wide("ProtoDeck");
    let mut hkey: HKEY = std::ptr::null_mut();

    let open_res = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            std::ptr::null(),
            &mut hkey,
            std::ptr::null_mut(),
        )
    };
    if open_res != 0 {
        anyhow::bail!(
            "Gagal membuka/membuat HKCU Run registry key (kode {})",
            open_res
        );
    }

    let result = if enable {
        let exe_path = std::env::current_exe()?;
        let cmd_val = build_windows_startup_command(&exe_path, start_minimized);
        let wide_val = to_wide(&cmd_val);
        let byte_len = (wide_val.len() * std::mem::size_of::<u16>()) as u32;
        let set_res = unsafe {
            RegSetValueExW(
                hkey,
                value_name.as_ptr(),
                0,
                REG_SZ,
                wide_val.as_ptr() as *const u8,
                byte_len,
            )
        };
        if set_res != 0 {
            Err(anyhow::anyhow!(
                "Gagal menulis Startup Registry (kode {})",
                set_res
            ))
        } else {
            Ok(cmd_val)
        }
    } else {
        unsafe {
            let _ = RegDeleteValueW(hkey, value_name.as_ptr());
        }
        Ok(String::new())
    };

    unsafe {
        RegCloseKey(hkey);
    }

    // Also update Windows 10/11 Explorer\StartupApproved\Run so Task Manager never blocks Startup
    let appr_subkey =
        to_wide(r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run");
    let mut appr_key: HKEY = std::ptr::null_mut();
    let appr_open = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            appr_subkey.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            std::ptr::null(),
            &mut appr_key,
            std::ptr::null_mut(),
        )
    };
    if appr_open == 0 {
        if enable {
            let approved_bytes: [u8; 12] = [0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            unsafe {
                let _ = RegSetValueExW(
                    appr_key,
                    value_name.as_ptr(),
                    0,
                    REG_BINARY,
                    approved_bytes.as_ptr(),
                    approved_bytes.len() as u32,
                );
            }
        } else {
            unsafe {
                let _ = RegDeleteValueW(appr_key, value_name.as_ptr());
            }
        }
        unsafe {
            RegCloseKey(appr_key);
        }
    }

    result
}

#[cfg(not(windows))]
pub fn set_windows_auto_start(enable: bool, start_minimized: bool) -> Result<String> {
    if enable {
        let exe = std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("protodeck.exe"));
        Ok(build_windows_startup_command(&exe, start_minimized))
    } else {
        Ok(String::new())
    }
}
