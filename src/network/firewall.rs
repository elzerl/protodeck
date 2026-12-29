use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use std::path::Path;

use crate::config::models::{ProtocolKind, ServerProfile};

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

pub fn rule_name_for_profile(profile: &ServerProfile) -> String {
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

pub const APP_INBOUND_RULE_NAME: &str = "ProtoDeck - App Inbound";

fn ps_escape_single(s: &str) -> String {
    s.replace('\'', "''")
}

/// Encode a PowerShell script as UTF-16LE Base64 for `-EncodedCommand`, avoiding all cmd.exe quoting issues.
pub fn encode_powershell_utf16le_base64(script: &str) -> String {
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    BASE64.encode(bytes)
}

/// Build the legacy `netsh` preview string (kept for display/inspection).
pub fn build_netsh_add_command(profile: &ServerProfile) -> String {
    let rule_name = rule_name_for_profile(profile);
    let ports = profile.firewall_ports_spec();
    format!(
        "netsh advfirewall firewall delete rule name=\"{rule}\" >nul 2>&1 & netsh advfirewall firewall add rule name=\"{rule}\" dir=in action=allow protocol=TCP localport={ports} remoteip=any profile=any enable=yes",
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

/// Build a PowerShell script that:
/// 1. Removes any Windows Defender Inbound **Block** rules targeting `exe_path` (which override Allow rules).
/// 2. Creates/replaces an Inbound Allow rule for `exe_path` on Profile=Any, RemoteAddress=Any.
/// 3. Creates/replaces the TCP port rule for `profile` on Profile=Any, RemoteAddress=Any (including FTP passive ports).
/// Falls back to `netsh` if `New-NetFirewallRule` is unavailable.
pub fn build_firewall_apply_powershell(profile: &ServerProfile, exe_path: Option<&Path>) -> String {
    let rule_name = ps_escape_single(&rule_name_for_profile(profile));
    let app_rule_name = ps_escape_single(APP_INBOUND_RULE_NAME);
    let netsh_ports = profile.firewall_ports_spec();
    let ps_ports = match profile.protocol {
        ProtocolKind::Ftp
            if profile.ftp_passive_start > 0
                && profile.ftp_passive_end >= profile.ftp_passive_start =>
        {
            format!(
                "@('{}','{}-{}')",
                profile.port, profile.ftp_passive_start, profile.ftp_passive_end
            )
        }
        _ => format!("@('{}')", profile.port),
    };

    let mut script = String::from("$ErrorActionPreference = 'Stop'\n");
    if let Some(exe) = exe_path {
        let exe_str = ps_escape_single(&exe.to_string_lossy());
        script.push_str(&format!(
            r#"$exe = '{exe_str}'
Get-NetFirewallRule -Direction Inbound -Action Block -ErrorAction SilentlyContinue | ForEach-Object {{
    $af = $_ | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue
    if ($af -and $af.Program -ieq $exe) {{
        Remove-NetFirewallRule -Name $_.Name -ErrorAction SilentlyContinue
    }}
}}
Get-NetFirewallRule -DisplayName '{app_rule_name}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
try {{
    New-NetFirewallRule -DisplayName '{app_rule_name}' -Program $exe -Direction Inbound -Action Allow -Profile Any -RemoteAddress Any -Enabled True | Out-Null
}} catch {{
    & netsh advfirewall firewall delete rule name="{app_rule_name}" | Out-Null
    & netsh advfirewall firewall add rule name="{app_rule_name}" dir=in action=allow program="$exe" remoteip=any profile=any enable=yes | Out-Null
}}
"#,
            exe_str = exe_str,
            app_rule_name = app_rule_name
        ));
    }

    script.push_str(&format!(
        r#"Get-NetFirewallRule -DisplayName '{rule_name}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
try {{
    New-NetFirewallRule -DisplayName '{rule_name}' -Direction Inbound -Action Allow -Protocol TCP -LocalPort {ps_ports} -Profile Any -RemoteAddress Any -Enabled True | Out-Null
}} catch {{
    & netsh advfirewall firewall delete rule name="{rule_name}" | Out-Null
    & netsh advfirewall firewall add rule name="{rule_name}" dir=in action=allow protocol=TCP localport={netsh_ports} remoteip=any profile=any enable=yes | Out-Null
}}
"#,
        rule_name = rule_name,
        ps_ports = ps_ports,
        netsh_ports = netsh_ports
    ));

    script
}

pub fn build_firewall_delete_powershell(profile: &ServerProfile) -> String {
    let rule_name = ps_escape_single(&rule_name_for_profile(profile));
    format!(
        "Get-NetFirewallRule -DisplayName '{rule_name}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue\n",
        rule_name = rule_name
    )
}

#[cfg(windows)]
fn run_hidden_powershell(script: &str) -> std::io::Result<std::process::Output> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let encoded = encode_powershell_utf16le_base64(script);
    Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-EncodedCommand",
            &encoded,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
}

/// Locale-independent Windows 11 firewall rule inspection via PowerShell with netsh fallback.
#[cfg(windows)]
pub fn check_profile_firewall_rule(profile: &ServerProfile) -> FirewallRuleStatus {
    let rule_name = ps_escape_single(&rule_name_for_profile(profile));
    let ps = format!(
        r#"$r = Get-NetFirewallRule -DisplayName '{rule_name}' -Enabled True -ErrorAction SilentlyContinue | Where-Object {{ $_.Action -eq 'Allow' -and $_.Direction -eq 'Inbound' }} | Select-Object -First 1
if (-not $r) {{ Write-Output 'MISSING'; exit 0 }}
$addr = ($r | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue).RemoteAddress
if ($addr -and ($addr -contains 'Any' -or $addr -eq 'Any' -or $addr -eq '*')) {{
    Write-Output 'ANY'
}} else {{
    Write-Output 'RESTRICTED'
}}"#,
        rule_name = rule_name
    );

    if let Ok(out) = run_hidden_powershell(&ps) {
        if out.status.success() {
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_ascii_uppercase();
            if stdout.contains("ANY") {
                return FirewallRuleStatus::ConfiguredAnyIp;
            } else if stdout.contains("RESTRICTED") {
                return FirewallRuleStatus::ConfiguredRestricted;
            } else if stdout.contains("MISSING") {
                return FirewallRuleStatus::Missing;
            }
        }
    }

    // Fallback to netsh if PowerShell cmdlet isn't accessible
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let output = Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "show",
            "rule",
            &format!("name={}", rule_name_for_profile(profile)),
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    match output {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            if !out.status.success() || stdout.contains("No rules match") {
                return FirewallRuleStatus::Missing;
            }
            let lower = stdout.to_ascii_lowercase();
            if lower.contains("any") {
                FirewallRuleStatus::ConfiguredAnyIp
            } else {
                FirewallRuleStatus::ConfiguredRestricted
            }
        }
        Err(e) => FirewallRuleStatus::Error(e.to_string()),
    }
}

#[cfg(not(windows))]
pub fn check_profile_firewall_rule(_profile: &ServerProfile) -> FirewallRuleStatus {
    FirewallRuleStatus::NonWindowsPlatform
}

/// Checks if Windows Defender Firewall has any enabled Inbound **Block** rule targeting this executable.
#[cfg(windows)]
pub fn has_blocking_app_firewall_rule() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let exe_str = ps_escape_single(&exe.to_string_lossy());
    let ps = format!(
        r#"$exe = '{exe_str}'
$hit = Get-NetFirewallRule -Direction Inbound -Action Block -Enabled True -ErrorAction SilentlyContinue | Where-Object {{
    ($_ | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue).Program -ieq $exe
}} | Select-Object -First 1
if ($hit) {{ Write-Output 'BLOCKED' }} else {{ Write-Output 'CLEAR' }}"#,
        exe_str = exe_str
    );
    match run_hidden_powershell(&ps) {
        Ok(out) if out.status.success() => {
            String::from_utf8_lossy(&out.stdout).trim().contains("BLOCKED")
        }
        _ => false,
    }
}

#[cfg(not(windows))]
pub fn has_blocking_app_firewall_rule() -> bool {
    false
}

/// Returns `(InterfaceAlias, NetworkCategory)` pairs on Windows 11 (e.g. `("Wi-Fi", "Public")`).
#[cfg(windows)]
pub fn get_windows_network_profiles() -> Vec<(String, String)> {
    let ps = r#"Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object { "$($_.InterfaceAlias)|$($_.NetworkCategory)" }"#;
    let Ok(out) = run_hidden_powershell(ps) else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let (alias, cat) = line.trim().split_once('|')?;
            Some((alias.trim().to_string(), cat.trim().to_string()))
        })
        .collect()
}

#[cfg(not(windows))]
pub fn get_windows_network_profiles() -> Vec<(String, String)> {
    Vec::new()
}

/// Triggers minimal UAC elevation via `ShellExecuteExW("runas")` running encoded PowerShell,
/// waiting synchronously for the elevated helper to finish so UI status refreshes accurately.
#[cfg(windows)]
pub fn apply_cross_gateway_firewall_rule(profile: &ServerProfile) -> Result<String> {
    let exe_path = std::env::current_exe().ok();
    let script = build_firewall_apply_powershell(profile, exe_path.as_deref());
    run_elevated_powershell(&script)?;
    Ok(format!(
        "Aturan Firewall berhasil diterapkan untuk TCP {} (remoteip=any, termasuk app allow & hapus block rule).",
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
    let script = build_firewall_delete_powershell(profile);
    run_elevated_powershell(&script)?;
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
fn run_elevated_powershell(script: &str) -> Result<()> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    let encoded = encode_powershell_utf16le_base64(script);
    let verb = to_wide("runas");
    let file = to_wide("powershell.exe");
    let params = to_wide(&format!(
        "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand {}",
        encoded
    ));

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
        anyhow::bail!("UAC dibatalkan atau gagal diluncurkan ({})", err);
    }

    if !info.hProcess.is_null() {
        let wait_res = unsafe { WaitForSingleObject(info.hProcess, 60_000) };
        let mut exit_code: u32 = 1;
        let got_code = unsafe { GetExitCodeProcess(info.hProcess, &mut exit_code) };
        unsafe {
            CloseHandle(info.hProcess);
        }
        // WAIT_OBJECT_0 == 0
        if wait_res != 0 {
            anyhow::bail!("Timeout menunggu perintah Firewall (kode wait {})", wait_res);
        }
        if got_code == 0 || exit_code != 0 {
            anyhow::bail!("Perintah Firewall selesai dengan exit code {}", exit_code);
        }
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

/// Register or unregister ProtoDeck in Windows Startup (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`).
#[cfg(windows)]
pub fn set_windows_auto_start(enable: bool) -> Result<()> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_SET_VALUE, REG_SZ,
    };

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    let subkey = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Run");
    let value_name = to_wide("ProtoDeck");
    let mut hkey: HKEY = std::ptr::null_mut();

    let open_res = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut hkey,
        )
    };
    if open_res != 0 {
        anyhow::bail!("Failed to open HKCU Run registry key (code {})", open_res);
    }

    let result = if enable {
        let exe_path = std::env::current_exe()?;
        let cmd_val = format!("\"{}\" --minimized", exe_path.to_string_lossy());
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
                "Failed to write startup registry value (code {})",
                set_res
            ))
        } else {
            Ok(())
        }
    } else {
        unsafe {
            let _ = RegDeleteValueW(hkey, value_name.as_ptr());
        }
        Ok(())
    };

    unsafe {
        RegCloseKey(hkey);
    }
    result
}

#[cfg(not(windows))]
pub fn set_windows_auto_start(_enable: bool) -> Result<()> {
    Ok(())
}
