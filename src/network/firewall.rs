use crate::config::models::ServerProfile;
use anyhow::Result;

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

/// Build the exact `netsh` command string that opens cross-gateway (`remoteip=any`) inbound TCP access.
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

#[cfg(windows)]
pub fn check_profile_firewall_rule(profile: &ServerProfile) -> FirewallRuleStatus {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let rule_name = rule_name_for_profile(profile);
    let output = Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "show",
            "rule",
            &format!("name={}", rule_name),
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
            if lower.contains("remoteip:") && lower.contains("any") {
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

/// Triggers minimal UAC elevation via `ShellExecuteW("runas")` ONLY for applying the netsh firewall rule.
#[cfg(windows)]
pub fn apply_cross_gateway_firewall_rule(profile: &ServerProfile) -> Result<String> {
    let cmd = build_netsh_add_command(profile);
    run_elevated_cmd(&cmd)?;
    Ok(format!(
        "UAC elevation requested to open TCP {} (remoteip=any)",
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
    let cmd = build_netsh_delete_command(profile);
    run_elevated_cmd(&cmd)?;
    Ok(format!(
        "UAC elevation requested to remove rule '{}'",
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
fn run_elevated_cmd(cmd_args: &str) -> Result<()> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    let verb = to_wide("runas");
    let file = to_wide("cmd.exe");
    let params = to_wide(&format!("/C {}", cmd_args));

    let res = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            SW_HIDE,
        )
    };

    if (res as isize) <= 32 {
        anyhow::bail!(
            "ShellExecuteW UAC elevation failed or was cancelled (code {})",
            res as isize
        );
    }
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
