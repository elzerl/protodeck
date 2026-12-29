use chrono::Local;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::config::models::{IpFilterMode, ProtocolKind, SecurityConfig, ServerProfile, UserAccount, WebDavAuthMode};
use crate::network::firewall::{
    check_profile_firewall_rule, get_windows_network_profiles, has_blocking_app_firewall_rule,
    FirewallRuleStatus,
};
use crate::network::interfaces::{discover_interfaces, is_apipa_ipv4, primary_lan_ip};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckLevel {
    Pass,
    Warn,
    Fail,
}

impl CheckLevel {
    pub fn label(&self) -> &'static str {
        match self {
            CheckLevel::Pass => "PASS",
            CheckLevel::Warn => "WARN",
            CheckLevel::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone)]
pub struct DiagnosticCheck {
    pub title: String,
    pub level: CheckLevel,
    pub detail: String,
    pub fix_hint: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SelfTestReport {
    pub profile_id: String,
    pub profile_name: String,
    pub protocol: ProtocolKind,
    pub tested_url: String,
    pub timestamp: String,
    pub checks: Vec<DiagnosticCheck>,
    pub needs_firewall_fix: bool,
}

impl SelfTestReport {
    pub fn fail_count(&self) -> usize {
        self.checks.iter().filter(|c| c.level == CheckLevel::Fail).count()
    }

    pub fn warn_count(&self) -> usize {
        self.checks.iter().filter(|c| c.level == CheckLevel::Warn).count()
    }

    pub fn pass_count(&self) -> usize {
        self.checks.iter().filter(|c| c.level == CheckLevel::Pass).count()
    }
}

pub async fn run_profile_self_test(
    profile: ServerProfile,
    users: Vec<UserAccount>,
    security_cfg: SecurityConfig,
    banned_count: usize,
    display_ip: String,
    is_running: bool,
) -> SelfTestReport {
    let mut checks = Vec::new();
    let mut needs_firewall_fix = false;
    let tested_url = profile.connect_url(&display_ip);

    // 1. Server Run Status
    if is_running {
        checks.push(DiagnosticCheck {
            title: "Status Server".to_string(),
            level: CheckLevel::Pass,
            detail: format!("Server '{}' sedang berjalan pada {}:{}.", profile.name, profile.bind_ip, profile.port),
            fix_hint: None,
        });
    } else {
        checks.push(DiagnosticCheck {
            title: "Status Server".to_string(),
            level: CheckLevel::Fail,
            detail: format!("Server '{}' belum aktif (status: OFF).", profile.name),
            fix_hint: Some("Klik tombol 'Start' pada kartu profil terlebih dahulu.".to_string()),
        });
    }

    // 2. Adapter & Active IP Verification
    let interfaces = discover_interfaces();
    let recommended_ip = primary_lan_ip(&interfaces);
    let parsed_display: Option<Ipv4Addr> = display_ip.parse().ok();
    let matched_iface = parsed_display.and_then(|ip| interfaces.iter().find(|i| i.ip == ip));

    if let Some(ip) = parsed_display {
        if ip.is_loopback() {
            checks.push(DiagnosticCheck {
                title: "Adapter & Active IP".to_string(),
                level: CheckLevel::Warn,
                detail: format!("Active IP saat ini adalah loopback ({}). HP tidak bisa mengakses IP ini.", display_ip),
                fix_hint: Some(format!("Pilih IP LAN/Wi-Fi di dropdown Active IP (saran: {}).", recommended_ip)),
            });
        } else if is_apipa_ipv4(ip) {
            checks.push(DiagnosticCheck {
                title: "Adapter & Active IP".to_string(),
                level: CheckLevel::Warn,
                detail: format!("Active IP {} adalah alamat APIPA (tidak mendapat DHCP dari router).", display_ip),
                fix_hint: Some(format!("Pastikan PC terhubung ke Wi-Fi/LAN lalu pilih {}.", recommended_ip)),
            });
        } else if let Some(iface) = matched_iface {
            if iface.kind_hint == "Virtual/VPN" {
                checks.push(DiagnosticCheck {
                    title: "Adapter & Active IP".to_string(),
                    level: CheckLevel::Warn,
                    detail: format!("Active IP {} berada di adapter virtual/VPN ({}). HP di jaringan Wi-Fi/LAN mungkin tidak bisa menjangkaunya.", display_ip, iface.name),
                    fix_hint: Some(format!("Ganti dropdown Active IP ke adapter utama: {}.", recommended_ip)),
                });
            } else if recommended_ip != display_ip && !interfaces.iter().any(|i| i.ip == ip && i.is_default_route) {
                checks.push(DiagnosticCheck {
                    title: "Adapter & Active IP".to_string(),
                    level: CheckLevel::Warn,
                    detail: format!("Active IP {} ({}) bukan rute utama OS. Rute utama saat ini: {}.", display_ip, iface.name, recommended_ip),
                    fix_hint: Some(format!("Jika HP gagal terhubung, coba pilih {} di dropdown Active IP.", recommended_ip)),
                });
            } else {
                checks.push(DiagnosticCheck {
                    title: "Adapter & Active IP".to_string(),
                    level: CheckLevel::Pass,
                    detail: format!("Active IP {} ({} - {}) siap diakses dari jaringan lokal.", display_ip, iface.kind_hint, iface.name),
                    fix_hint: None,
                });
            }
        } else {
            checks.push(DiagnosticCheck {
                title: "Adapter & Active IP".to_string(),
                level: CheckLevel::Warn,
                detail: format!("IP {} tidak ditemukan di daftar adapter aktif saat ini.", display_ip),
                fix_hint: Some(format!("Refresh adapter atau pilih {}.", recommended_ip)),
            });
        }
    } else {
        checks.push(DiagnosticCheck {
            title: "Adapter & Active IP".to_string(),
            level: CheckLevel::Warn,
            detail: format!("Format Active IP '{}' bukan IPv4 standar.", display_ip),
            fix_hint: Some(format!("Pilih IP LAN/Wi-Fi seperti {}.", recommended_ip)),
        });
    }

    // 3. Local Loopback Probe (127.0.0.1:<port>)
    if profile.bind_ip == "0.0.0.0" || profile.bind_ip == "127.0.0.1" {
        let local_check = probe_endpoint(&profile, IpAddr::V4(Ipv4Addr::LOCALHOST), "Tes Lokal (127.0.0.1)").await;
        checks.push(local_check);
    } else if let Ok(bind_addr) = profile.bind_ip.parse::<IpAddr>() {
        checks.push(probe_endpoint(&profile, bind_addr, &format!("Tes Bind IP ({})", bind_addr)).await);
    }

    // 4. LAN IP Probe (<display_ip>:<port>)
    if let Ok(lan_ip) = display_ip.parse::<Ipv4Addr>() {
        if !lan_ip.is_loopback() {
            checks.push(probe_endpoint(&profile, IpAddr::V4(lan_ip), &format!("Tes Akses IP LAN ({})", lan_ip)).await);
        }
    }

    // 5. Windows Firewall & Network Profile Check
    let fw_status = check_profile_firewall_rule(&profile);
    let blocked_app = has_blocking_app_firewall_rule();
    let net_profiles = get_windows_network_profiles();
    let public_net_names: Vec<String> = net_profiles
        .iter()
        .filter(|(_, cat)| cat.eq_ignore_ascii_case("Public"))
        .map(|(alias, _)| alias.clone())
        .collect();

    if blocked_app {
        needs_firewall_fix = true;
        checks.push(DiagnosticCheck {
            title: "Windows Firewall".to_string(),
            level: CheckLevel::Fail,
            detail: "Ditemukan aturan Inbound BLOCK Windows Defender untuk protodeck.exe! Aturan BLOCK ini memutus seluruh akses dari HP meskipun port sudah di-Allow.".to_string(),
            fix_hint: Some("Klik tombol 'Buka Firewall Windows' untuk menghapus BLOCK rule dan membuat aturan ALLOW otomatis.".to_string()),
        });
    } else {
        match fw_status {
            FirewallRuleStatus::ConfiguredAnyIp => {
                checks.push(DiagnosticCheck {
                    title: "Windows Firewall".to_string(),
                    level: CheckLevel::Pass,
                    detail: format!("Aturan Inbound TCP {} sudah aktif (remoteip=any, lintas gateway).", profile.firewall_ports_spec()),
                    fix_hint: None,
                });
            }
            FirewallRuleStatus::ConfiguredRestricted => {
                needs_firewall_fix = true;
                checks.push(DiagnosticCheck {
                    title: "Windows Firewall".to_string(),
                    level: CheckLevel::Warn,
                    detail: "Aturan Firewall hanya mengizinkan Local Subnet (bukan Any IP / lintas gateway).".to_string(),
                    fix_hint: Some("Klik 'Buka Firewall Windows' agar HP dari beda subnet/gateway tetap tembus.".to_string()),
                });
            }
            FirewallRuleStatus::Missing => {
                needs_firewall_fix = true;
                let extra = if !public_net_names.is_empty() {
                    format!(" Jaringan '{}' terdeteksi sebagai Public (Windows 11 memblokir koneksi masuk secara default).", public_net_names.join(", "))
                } else {
                    String::new()
                };
                checks.push(DiagnosticCheck {
                    title: "Windows Firewall".to_string(),
                    level: CheckLevel::Fail,
                    detail: format!("Belum ada aturan Inbound TCP {} untuk ProtoDeck di Windows Firewall.{}", profile.firewall_ports_spec(), extra),
                    fix_hint: Some("Klik tombol 'Buka Firewall Windows' di bawah ini untuk membuat aturan otomatis (UAC).".to_string()),
                });
            }
            FirewallRuleStatus::NonWindowsPlatform => {
                checks.push(DiagnosticCheck {
                    title: "Windows Firewall".to_string(),
                    level: CheckLevel::Pass,
                    detail: "Berjalan di Linux/macOS — pengecekan Windows Firewall dilewati.".to_string(),
                    fix_hint: None,
                });
            }
            FirewallRuleStatus::Error(e) => {
                needs_firewall_fix = true;
                checks.push(DiagnosticCheck {
                    title: "Windows Firewall".to_string(),
                    level: CheckLevel::Warn,
                    detail: format!("Tidak bisa membaca status Firewall: {}", e),
                    fix_hint: Some("Coba klik 'Buka Firewall Windows' untuk menerapkan aturan ulang.".to_string()),
                });
            }
        }
    }

    // 6. Virtual Folder Mounts Check
    let allowed_users: Vec<&UserAccount> = users
        .iter()
        .filter(|u| {
            u.enabled
                && (profile.allowed_users.is_empty() || profile.allowed_users.contains(&u.id))
        })
        .collect();

    if allowed_users.is_empty() {
        checks.push(DiagnosticCheck {
            title: "Folder Virtual (Mounts)".to_string(),
            level: CheckLevel::Fail,
            detail: "Tidak ada user aktif yang diizinkan pada profil ini.".to_string(),
            fix_hint: Some("Edit profil ini dan centang minimal 1 user aktif (misal admin).".to_string()),
        });
    } else {
        let mut total_mounts = 0usize;
        let mut missing_paths = Vec::new();
        for u in &allowed_users {
            for m in &u.mounts {
                total_mounts += 1;
                if !Path::new(&m.host_path).exists() {
                    missing_paths.push(format!("{} -> {}", m.virtual_path, m.host_path));
                }
            }
        }
        if total_mounts == 0 {
            checks.push(DiagnosticCheck {
                title: "Folder Virtual (Mounts)".to_string(),
                level: CheckLevel::Fail,
                detail: "User aktif belum memiliki mapping folder virtual.".to_string(),
                fix_hint: Some("Buka tab 'Users & Folders' dan tambahkan minimal 1 Virtual Mount.".to_string()),
            });
        } else if !missing_paths.is_empty() {
            checks.push(DiagnosticCheck {
                title: "Folder Virtual (Mounts)".to_string(),
                level: CheckLevel::Warn,
                detail: format!("Folder host tidak ditemukan: {}", missing_paths.join(", ")),
                fix_hint: Some("Periksa kembali path folder di tab 'Users & Folders'.".to_string()),
            });
        } else {
            checks.push(DiagnosticCheck {
                title: "Folder Virtual (Mounts)".to_string(),
                level: CheckLevel::Pass,
                detail: format!("{} user aktif dengan {} mount folder siap diakses.", allowed_users.len(), total_mounts),
                fix_hint: None,
            });
        }
    }

    // 7. IP Filter & Auto-Ban Check
    match security_cfg.ip_filter_mode {
        IpFilterMode::Disabled if banned_count == 0 => {
            checks.push(DiagnosticCheck {
                title: "Filter IP & Auto-Ban".to_string(),
                level: CheckLevel::Pass,
                detail: "Filter CIDR nonaktif & tidak ada IP yang diblokir.".to_string(),
                fix_hint: None,
            });
        }
        IpFilterMode::AllowList => {
            checks.push(DiagnosticCheck {
                title: "Filter IP & Auto-Ban".to_string(),
                level: CheckLevel::Warn,
                detail: format!(
                    "Whitelist aktif ({} CIDR). IP HP di luar daftar akan ditolak (403). Banned: {}.",
                    security_cfg.allowed_cidrs.len(),
                    banned_count
                ),
                fix_hint: Some("Pastikan subnet Wi-Fi HP ada di daftar Allowed CIDRs (tab Security / IP).".to_string()),
            });
        }
        IpFilterMode::BlockList => {
            checks.push(DiagnosticCheck {
                title: "Filter IP & Auto-Ban".to_string(),
                level: if banned_count > 0 { CheckLevel::Warn } else { CheckLevel::Pass },
                detail: format!(
                    "Blacklist aktif ({} CIDR). Banned saat ini: {}.",
                    security_cfg.blocked_cidrs.len(),
                    banned_count
                ),
                fix_hint: if banned_count > 0 {
                    Some("Cek tab 'Security / IP' dan Unban jika IP HP Anda terblokir.".to_string())
                } else {
                    None
                },
            });
        }
        IpFilterMode::Disabled => {
            checks.push(DiagnosticCheck {
                title: "Filter IP & Auto-Ban".to_string(),
                level: CheckLevel::Warn,
                detail: format!("Saat ini ada {} IP yang sedang di-auto-ban.", banned_count),
                fix_hint: Some("Buka tab 'Security / IP' untuk melihat atau Unban IP.".to_string()),
            });
        }
    }

    SelfTestReport {
        profile_id: profile.id,
        profile_name: profile.name,
        protocol: profile.protocol,
        tested_url,
        timestamp: Local::now().format("%H:%M:%S").to_string(),
        checks,
        needs_firewall_fix,
    }
}

async fn probe_endpoint(profile: &ServerProfile, ip: IpAddr, title: &str) -> DiagnosticCheck {
    let addr = SocketAddr::new(ip, profile.port);
    let stream_res = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr)).await;
    let mut stream = match stream_res {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return DiagnosticCheck {
                title: title.to_string(),
                level: CheckLevel::Fail,
                detail: format!("Gagal terhubung TCP ke {} ({}).", addr, e),
                fix_hint: Some("Pastikan server sudah Start dan Bind IP cocok (disarankan 0.0.0.0).".to_string()),
            };
        }
        Err(_) => {
            return DiagnosticCheck {
                title: title.to_string(),
                level: CheckLevel::Fail,
                detail: format!("Timeout menghubungkan TCP ke {} (>2 detik).", addr),
                fix_hint: Some("Periksa Windows Firewall atau konflik Bind IP.".to_string()),
            };
        }
    };

    match profile.protocol {
        ProtocolKind::WebDav => {
            let prefix = profile.normalized_webdav_prefix();
            let health_req = format!(
                "GET /__protodeck_health HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                addr
            );
            if stream.write_all(health_req.as_bytes()).await.is_err() {
                return DiagnosticCheck {
                    title: title.to_string(),
                    level: CheckLevel::Fail,
                    detail: format!("TCP terhubung ke {} tetapi gagal mengirim HTTP request.", addr),
                    fix_hint: None,
                };
            }
            let mut buf = Vec::with_capacity(1024);
            let _ = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut buf)).await;
            let text = String::from_utf8_lossy(&buf);
            if !text.contains("200 OK") || !text.contains("ProtoDeck") {
                return DiagnosticCheck {
                    title: title.to_string(),
                    level: CheckLevel::Fail,
                    detail: format!("Port {} merespons bukan dari ProtoDeck (kemungkinan bentrok dengan aplikasi lain!).", addr),
                    fix_hint: Some("Ubah Port TCP profil ini ke port lain (misal 5050 atau 8080).".to_string()),
                };
            }

            // Extra check for Strict Basic Auth X-plore header compliance
            if profile.webdav_auth_mode == WebDavAuthMode::StrictBasic {
                if let Ok(Ok(mut s2)) = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr)).await {
                    let root_path = if prefix.is_empty() { "/".to_string() } else { format!("{}/", prefix) };
                    let auth_req = format!(
                        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                        root_path, addr
                    );
                    if s2.write_all(auth_req.as_bytes()).await.is_ok() {
                        let mut b2 = vec![0u8; 1024];
                        if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(2), s2.read(&mut b2)).await {
                            let r2 = String::from_utf8_lossy(&b2[..n]);
                            let lower = r2.to_ascii_lowercase();
                            if lower.contains("401")
                                && lower.contains("www-authenticate: basic realm=\"protodeck\"")
                                && !lower.contains("digest")
                            {
                                return DiagnosticCheck {
                                    title: title.to_string(),
                                    level: CheckLevel::Pass,
                                    detail: format!("HTTP 200 health OK & Strict Basic Auth header valid di {} (siap untuk X-plore & Browser).", addr),
                                    fix_hint: None,
                                };
                            }
                        }
                    }
                }
            }

            DiagnosticCheck {
                title: title.to_string(),
                level: CheckLevel::Pass,
                detail: format!("WebDAV merespons HTTP 200 OK (ProtoDeck) di {}.", addr),
                fix_hint: None,
            }
        }
        ProtocolKind::Sftp => {
            let mut buf = [0u8; 128];
            let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
                .await
                .ok()
                .and_then(|r| r.ok())
                .unwrap_or(0);
            let banner = String::from_utf8_lossy(&buf[..n]).trim().to_string();
            if banner.starts_with("SSH-2.0-") {
                DiagnosticCheck {
                    title: title.to_string(),
                    level: CheckLevel::Pass,
                    detail: format!("SFTP siap di {} (banner: {}).", addr, banner),
                    fix_hint: None,
                }
            } else {
                DiagnosticCheck {
                    title: title.to_string(),
                    level: CheckLevel::Fail,
                    detail: format!("Banner SSH tidak valid di {}: '{}'", addr, banner),
                    fix_hint: Some("Periksa apakah port bentrok dengan aplikasi lain.".to_string()),
                }
            }
        }
        ProtocolKind::Ftp => {
            let mut buf = [0u8; 256];
            let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
                .await
                .ok()
                .and_then(|r| r.ok())
                .unwrap_or(0);
            let banner = String::from_utf8_lossy(&buf[..n]).trim().to_string();
            if banner.starts_with("220 ") && banner.contains("ProtoDeck") {
                DiagnosticCheck {
                    title: title.to_string(),
                    level: CheckLevel::Pass,
                    detail: format!("FTP siap di {} ({}).", addr, banner),
                    fix_hint: None,
                }
            } else {
                DiagnosticCheck {
                    title: title.to_string(),
                    level: CheckLevel::Fail,
                    detail: format!("Greeting FTP tidak valid di {}: '{}'", addr, banner),
                    fix_hint: Some("Periksa apakah port bentrok dengan aplikasi lain.".to_string()),
                }
            }
        }
    }
}
