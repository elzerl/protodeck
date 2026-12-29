use egui::{Color32, CornerRadius, RichText, Stroke};
use qrcode::QrCode;
use std::collections::HashMap;
use uuid::Uuid;

use crate::config::models::{
    ProtocolKind, ServerProfile, UserAccount, WebDavAuthMode,
};
use crate::core::manager::ProfileRunState;
use crate::core::telemetry::TelemetryHub;
use crate::network::firewall::FirewallRuleStatus;
use crate::network::interfaces::NetworkInterfaceInfo;
use crate::network::selftest::{CheckLevel, SelfTestReport};
use crate::ui::{
    colors, glass_accent_button, glass_card, glass_small_button, glass_subpanel, metric_glass_chip,
    pill_badge, section_header, status_dot_glow,
};

pub enum ProfileAction {
    Start(String),
    Stop(String),
    SaveProfile { profile: ServerProfile, is_new: bool },
    DeleteProfile(String),
    RunSelfTest(String),
    ApplyFirewall(String),
    OpenInBrowser(String),
}

#[derive(Default)]
pub struct ProfilesViewState {
    pub editor: Option<ProfileEditorModal>,
    pub qr_modal_profile_id: Option<String>,
    pub guide_modal_profile_id: Option<String>,
    pub copied_toast: Option<(String, std::time::Instant)>,
    pub selftest_open: bool,
    pub selftest_report: Option<SelfTestReport>,
}

pub struct ProfileEditorModal {
    pub is_new: bool,
    pub draft: ServerProfile,
    pub bw_limit_text: String,
    pub external_ip_text: String,
    pub validation_error: Option<String>,
}

impl ProfileEditorModal {
    pub fn new_profile(default_users: Vec<String>) -> Self {
        let mut draft = ServerProfile::default();
        draft.id = format!("p_{}", &Uuid::new_v4().simple().to_string()[..8]);
        draft.name = "WebDAV Profile".to_string();
        draft.allowed_users = default_users;
        Self {
            is_new: true,
            draft,
            bw_limit_text: String::new(),
            external_ip_text: String::new(),
            validation_error: None,
        }
    }

    pub fn edit_profile(profile: &ServerProfile) -> Self {
        let bw_limit_text = profile
            .bandwidth_limit_mbps
            .map(|v| format!("{}", v))
            .unwrap_or_default();
        let external_ip_text = profile.ftp_external_ip.clone().unwrap_or_default();
        Self {
            is_new: false,
            draft: profile.clone(),
            bw_limit_text,
            external_ip_text,
            validation_error: None,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn render_profiles_view(
    ctx: &egui::Context,
    ui: &mut egui::Ui,
    state: &mut ProfilesViewState,
    profiles: &[ServerProfile],
    users: &[UserAccount],
    interfaces: &[NetworkInterfaceInfo],
    statuses: &HashMap<String, ProfileRunState>,
    firewall_statuses: &HashMap<String, FirewallRuleStatus>,
    firewall_busy: bool,
    selftest_running: bool,
    display_ip: &str,
    telemetry: &TelemetryHub,
) -> Option<ProfileAction> {
    let mut action: Option<ProfileAction> = None;

    ui.horizontal(|ui| {
        section_header(
            ui,
            "Dashboard Profil Koneksi",
            Some("Jalankan WebDAV gaya Dufs, SFTP, atau FTP lintas gateway secara simultan"),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .add(glass_accent_button("+ Profil Baru", colors::ACCENT_CYAN))
                .clicked()
            {
                let default_users: Vec<String> = users.iter().take(1).map(|u| u.id.clone()).collect();
                state.editor = Some(ProfileEditorModal::new_profile(default_users));
            }
        });
    });

    ui.add_space(10.0);

    // Compact glass KPI summary strip
    let running_count = statuses.values().filter(|s| s.is_running()).count();
    let total_clients: usize = profiles
        .iter()
        .map(|p| telemetry.active_count_for_profile(&p.id))
        .sum();
    let fw_ok = firewall_statuses.values().any(|s| s.is_ok());
    ui.horizontal_wrapped(|ui| {
        metric_glass_chip(
            ui,
            "SERVER AKTIF",
            &format!("{} / {}", running_count, profiles.len()),
            if running_count > 0 {
                colors::STATUS_ON
            } else {
                colors::TEXT_SECONDARY
            },
        );
        metric_glass_chip(
            ui,
            "KLIEN TERHUBUNG",
            &format!("{} aktif", total_clients),
            colors::ACCENT_CYAN,
        );
        metric_glass_chip(ui, "ALAMAT LAN", display_ip, colors::ACCENT_INDIGO);
        metric_glass_chip(
            ui,
            "WINDOWS FIREWALL",
            if fw_ok {
                "Terbuka (Any IP)"
            } else if cfg!(windows) {
                "Perlu Cek"
            } else {
                "Dev Mode"
            },
            if fw_ok {
                colors::STATUS_ON
            } else if cfg!(windows) {
                colors::STATUS_WARN
            } else {
                colors::TEXT_MUTED
            },
        );
    });

    if let Some((msg, ts)) = &state.copied_toast {
        if ts.elapsed().as_secs() < 4 {
            ui.add_space(6.0);
            egui::Frame::new()
                .fill(Color32::from_rgba_unmultiplied(16, 185, 129, 32))
                .stroke(Stroke::new(
                    1.0_f32,
                    Color32::from_rgba_unmultiplied(52, 211, 153, 110),
                ))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::symmetric(12, 6))
                .show(ui, |ui| {
                    ui.label(RichText::new(msg).color(colors::STATUS_ON).size(12.5));
                });
        }
    }

    ui.add_space(10.0);

    egui::ScrollArea::vertical().show(ui, |ui| {
        if profiles.is_empty() {
            glass_card(ui, None, |ui| {
                ui.label(
                    RichText::new("Belum ada profil server. Klik '+ Profil Baru' untuk memulai.")
                        .color(colors::TEXT_MUTED),
                );
            });
        }

        for profile in profiles {
            let run_state = statuses
                .get(&profile.id)
                .cloned()
                .unwrap_or(ProfileRunState::Stopped);
            let is_running = run_state.is_running();
            let active_clients = telemetry.active_count_for_profile(&profile.id);
            let url = profile.connect_url(display_ip);

            let card_accent = match &run_state {
                ProfileRunState::Running => Some(colors::STATUS_ON),
                ProfileRunState::Starting => Some(colors::STATUS_WARN),
                ProfileRunState::Error(_) => Some(colors::STATUS_ERR),
                ProfileRunState::Stopped => None,
            };

            glass_card(ui, card_accent, |ui| {
                ui.horizontal(|ui| {
                    let (badge_txt, badge_bg, badge_fg, dot_col) = match &run_state {
                        ProfileRunState::Running => (
                            "LIVE",
                            Color32::from_rgb(16, 84, 58),
                            colors::STATUS_ON,
                            colors::STATUS_ON,
                        ),
                        ProfileRunState::Starting => (
                            "STARTING",
                            Color32::from_rgb(120, 62, 14),
                            colors::STATUS_WARN,
                            colors::STATUS_WARN,
                        ),
                        ProfileRunState::Error(_) => (
                            "ERR",
                            Color32::from_rgb(127, 29, 29),
                            colors::STATUS_ERR,
                            colors::STATUS_ERR,
                        ),
                        ProfileRunState::Stopped => (
                            "OFF",
                            Color32::from_rgb(40, 52, 74),
                            colors::TEXT_MUTED,
                            colors::STATUS_OFF,
                        ),
                    };
                    status_dot_glow(ui, dot_col, is_running);
                    pill_badge(ui, badge_txt, badge_bg, badge_fg);
                    pill_badge(
                        ui,
                        profile.protocol.label(),
                        Color32::from_rgb(14, 64, 110),
                        colors::ACCENT_CYAN,
                    );
                    ui.label(
                        RichText::new(&profile.name)
                            .strong()
                            .size(16.0)
                            .color(colors::TEXT_PRIMARY),
                    );

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if is_running {
                            if ui
                                .add(glass_accent_button("Stop", colors::STATUS_ERR))
                                .clicked()
                            {
                                action = Some(ProfileAction::Stop(profile.id.clone()));
                            }
                        } else if ui
                            .add(glass_accent_button("Start", colors::STATUS_ON))
                            .clicked()
                        {
                            action = Some(ProfileAction::Start(profile.id.clone()));
                        }

                        pill_badge(
                            ui,
                            &format!("TCP :{}", profile.port),
                            Color32::from_rgb(24, 34, 60),
                            colors::TEXT_SECONDARY,
                        );
                    });
                });

                ui.add_space(10.0);

                // Frosted Quick-Connect URL bar & action row
                glass_subpanel(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(&url)
                                .color(colors::ACCENT_CYAN)
                                .monospace()
                                .strong()
                                .size(13.5),
                        );
                        ui.add_space(4.0);
                        if ui.add(glass_small_button("Copy", None)).clicked() {
                            ctx.copy_text(url.clone());
                            state.copied_toast = Some((
                                format!("Disalin ke clipboard: {}", url),
                                std::time::Instant::now(),
                            ));
                        }
                        if ui.add(glass_small_button("QR", None)).clicked() {
                            state.qr_modal_profile_id = Some(profile.id.clone());
                        }
                        if ui
                            .add_enabled(
                                !selftest_running,
                                glass_small_button(
                                    if selftest_running {
                                        "Menguji..."
                                    } else {
                                        "Uji Sendiri"
                                    },
                                    Some(colors::ACCENT_CYAN),
                                ),
                            )
                            .clicked()
                        {
                            action = Some(ProfileAction::RunSelfTest(profile.id.clone()));
                        }
                        if is_running
                            && profile.protocol == ProtocolKind::WebDav
                            && ui
                                .add(glass_small_button("Buka di Browser", Some(colors::ACCENT_TEAL)))
                                .clicked()
                        {
                            let local_url = profile.connect_url("127.0.0.1");
                            action = Some(ProfileAction::OpenInBrowser(local_url));
                        }
                        if ui.add(glass_small_button("X-plore Guide", None)).clicked() {
                            state.guide_modal_profile_id = Some(profile.id.clone());
                        }
                        if ui.add(glass_small_button("Edit", None)).clicked() {
                            state.editor = Some(ProfileEditorModal::edit_profile(profile));
                        }
                        if !is_running
                            && ui
                                .add(glass_small_button("Hapus", Some(colors::STATUS_ERR)))
                                .clicked()
                        {
                            action = Some(ProfileAction::DeleteProfile(profile.id.clone()));
                        }
                    });
                });

                ui.add_space(8.0);

                // Profile metadata line
                let detail_line = match profile.protocol {
                    ProtocolKind::WebDav => format!(
                        "Auth: {}  |  Browser UI: {}  |  Bind: {}  |  Active: {} klien",
                        profile.webdav_auth_mode.short_label(),
                        if profile.enable_browser_ui { "ON" } else { "OFF" },
                        profile.bind_ip,
                        active_clients
                    ),
                    ProtocolKind::Sftp => format!(
                        "Auth: {}{}  |  Bind: {}  |  Active: {} klien",
                        if profile.sftp_allow_password { "Pass" } else { "" },
                        if profile.sftp_allow_pubkey {
                            if profile.sftp_allow_password {
                                "+Key"
                            } else {
                                "Key"
                            }
                        } else {
                            ""
                        },
                        profile.bind_ip,
                        active_clients
                    ),
                    ProtocolKind::Ftp => format!(
                        "Passive: {}-{}  |  Timeout: {}s  |  FTPS: {}  |  Bind: {}",
                        profile.ftp_passive_start,
                        profile.ftp_passive_end,
                        profile.ftp_idle_timeout_secs,
                        if profile.ftp_enable_ftps { "ON" } else { "OFF" },
                        profile.bind_ip
                    ),
                };

                let mount_summary = summarize_profile_mounts(profile, users);
                ui.label(
                    RichText::new(format!("{}  |  {}", detail_line, mount_summary))
                        .color(colors::TEXT_MUTED)
                        .size(12.0),
                );

                // Inline frosted Windows 11 Firewall warning on running profile card
                if cfg!(windows) && is_running {
                    let fw_status = firewall_statuses
                        .get(&profile.id)
                        .cloned()
                        .unwrap_or(FirewallRuleStatus::Missing);
                    if !fw_status.is_ok() {
                        ui.add_space(8.0);
                        egui::Frame::new()
                            .fill(Color32::from_rgba_unmultiplied(120, 53, 15, 115))
                            .stroke(Stroke::new(
                                1.0_f32,
                                Color32::from_rgba_unmultiplied(251, 191, 36, 130),
                            ))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(egui::Margin::symmetric(12, 8))
                            .show(ui, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "Windows Firewall belum terbuka ({}) — HP beda gateway mungkin tidak mendapat respon.",
                                            fw_status.label()
                                        ))
                                        .color(Color32::from_rgb(253, 224, 71))
                                        .size(12.0),
                                    );
                                    if ui
                                        .add_enabled(
                                            !firewall_busy,
                                            glass_small_button(
                                                if firewall_busy {
                                                    "Membuka..."
                                                } else {
                                                    "Buka Firewall Windows"
                                                },
                                                Some(colors::STATUS_ON),
                                            ),
                                        )
                                        .clicked()
                                    {
                                        action = Some(ProfileAction::ApplyFirewall(
                                            profile.id.clone(),
                                        ));
                                    }
                                    if ui.add(glass_small_button("Copy Perintah Admin", None)).clicked() {
                                        let exe = std::env::current_exe().ok();
                                        let cmds =
                                            crate::network::firewall::build_manual_admin_commands(
                                                profile,
                                                exe.as_deref(),
                                            );
                                        ctx.copy_text(cmds);
                                        state.copied_toast = Some((
                                            "Perintah netsh disalin! Paste di CMD (Run as Administrator).".to_string(),
                                            std::time::Instant::now(),
                                        ));
                                    }
                                });
                            });
                    }
                }

                if let ProfileRunState::Error(err) = &run_state {
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!("Error: {}", err))
                                .color(colors::STATUS_ERR)
                                .size(12.0),
                        );
                        if err.contains("Suggested free port")
                            && ui.add(glass_small_button("Ganti Port", Some(colors::ACCENT_CYAN))).clicked()
                        {
                            state.editor = Some(ProfileEditorModal::edit_profile(profile));
                        }
                    });
                }
            });

            ui.add_space(10.0);
        }
    });

    // Modal: Add / Edit Profile
    if let Some(editor) = &mut state.editor {
        let mut close_modal = false;
        let title = if editor.is_new {
            "Tambah Profil Server Baru"
        } else {
            "Edit Profil Server"
        };

        egui::Window::new(title)
            .collapsible(false)
            .resizable(true)
            .default_width(480.0)
            .show(ctx, |ui| {
                egui::Grid::new("profile_editor_grid")
                    .num_columns(2)
                    .spacing([12.0, 8.0])
                    .show(ui, |ui| {
                        ui.label("Nama Profil:");
                        ui.text_edit_singleline(&mut editor.draft.name);
                        ui.end_row();

                        ui.label("Protokol:");
                        let prev_proto = editor.draft.protocol;
                        egui::ComboBox::from_id_salt("proto_combo")
                            .selected_text(editor.draft.protocol.label())
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut editor.draft.protocol,
                                    ProtocolKind::WebDav,
                                    "WebDAV (Rekomendasi X-plore)",
                                );
                                ui.selectable_value(
                                    &mut editor.draft.protocol,
                                    ProtocolKind::Sftp,
                                    "SSH / SFTP (Pure Rust)",
                                );
                                ui.selectable_value(
                                    &mut editor.draft.protocol,
                                    ProtocolKind::Ftp,
                                    "FTP / FTPS (Anti-Drop)",
                                );
                            });
                        if editor.is_new && editor.draft.protocol != prev_proto {
                            editor.draft.port = editor.draft.protocol.default_port();
                        }
                        ui.end_row();

                        ui.label("Bind Interface IP:");
                        egui::ComboBox::from_id_salt("bind_ip_combo")
                            .selected_text(&editor.draft.bind_ip)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut editor.draft.bind_ip,
                                    "0.0.0.0".to_string(),
                                    "0.0.0.0 (Semua Adapter)",
                                );
                                for iface in interfaces {
                                    ui.selectable_value(
                                        &mut editor.draft.bind_ip,
                                        iface.ip.to_string(),
                                        iface.display_label(),
                                    );
                                }
                            });
                        ui.end_row();

                        ui.label("Port TCP:");
                        ui.add(egui::DragValue::new(&mut editor.draft.port).range(1..=65535));
                        ui.end_row();

                        ui.label("Bandwidth Cap (MB/s):");
                        ui.add(
                            egui::TextEdit::singleline(&mut editor.bw_limit_text)
                                .hint_text("Kosong = Unlimited"),
                        );
                        ui.end_row();

                        ui.label("Auto-Start:");
                        ui.checkbox(&mut editor.draft.auto_start, "Jalankan otomatis saat dibuka");
                        ui.end_row();
                    });

                ui.separator();

                // Protocol-specific settings
                match editor.draft.protocol {
                    ProtocolKind::WebDav => {
                        ui.label(RichText::new("Pengaturan WebDAV").strong());
                        egui::ComboBox::from_label("Mode Autentikasi")
                            .selected_text(editor.draft.webdav_auth_mode.label())
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut editor.draft.webdav_auth_mode,
                                    WebDavAuthMode::StrictBasic,
                                    WebDavAuthMode::StrictBasic.label(),
                                );
                                ui.selectable_value(
                                    &mut editor.draft.webdav_auth_mode,
                                    WebDavAuthMode::NoAuth,
                                    WebDavAuthMode::NoAuth.label(),
                                );
                                ui.selectable_value(
                                    &mut editor.draft.webdav_auth_mode,
                                    WebDavAuthMode::Digest,
                                    WebDavAuthMode::Digest.label(),
                                );
                                ui.selectable_value(
                                    &mut editor.draft.webdav_auth_mode,
                                    WebDavAuthMode::PrefixNoAuth,
                                    WebDavAuthMode::PrefixNoAuth.label(),
                                );
                            });
                        ui.horizontal(|ui| {
                            ui.label("Path Prefix (opsional):");
                            ui.add(
                                egui::TextEdit::singleline(&mut editor.draft.webdav_path_prefix)
                                    .hint_text("/inbox-9x2a"),
                            );
                        });
                        ui.checkbox(
                            &mut editor.draft.enable_browser_ui,
                            "Enable Browser Upload UI (Drag-and-Drop di Chrome Android)",
                        );
                    }
                    ProtocolKind::Sftp => {
                        ui.label(RichText::new("Pengaturan SSH / SFTP").strong());
                        ui.checkbox(
                            &mut editor.draft.sftp_allow_password,
                            "Izinkan Autentikasi Password",
                        );
                        ui.checkbox(
                            &mut editor.draft.sftp_allow_pubkey,
                            "Izinkan SSH Public Key (.pub)",
                        );
                    }
                    ProtocolKind::Ftp => {
                        ui.label(RichText::new("Pengaturan FTP / FTPS Anti-Drop").strong());
                        ui.horizontal(|ui| {
                            ui.label("Passive Port Range:");
                            ui.add(
                                egui::DragValue::new(&mut editor.draft.ftp_passive_start)
                                    .range(1024..=65535),
                            );
                            ui.label("-");
                            ui.add(
                                egui::DragValue::new(&mut editor.draft.ftp_passive_end)
                                    .range(1024..=65535),
                            );
                        });
                        ui.horizontal(|ui| {
                            ui.label("Idle Timeout (detik):");
                            ui.add(
                                egui::DragValue::new(&mut editor.draft.ftp_idle_timeout_secs)
                                    .range(30..=86400),
                            );
                        });
                        ui.horizontal(|ui| {
                            ui.label("External IP Override:");
                            ui.add(
                                egui::TextEdit::singleline(&mut editor.external_ip_text)
                                    .hint_text("Opsional (misal IP LAN 192.168.x.x)"),
                            );
                        });
                        ui.checkbox(
                            &mut editor.draft.ftp_enable_ftps,
                            "Aktifkan Explicit FTPS (TLS Auto-Cert)",
                        );
                    }
                }

                ui.separator();
                ui.label(RichText::new("User yang Diizinkan:").strong());
                for u in users {
                    let mut checked = editor.draft.allowed_users.contains(&u.id);
                    if ui
                        .checkbox(&mut checked, format!("{} ({} mount)", u.username, u.mounts.len()))
                        .changed()
                    {
                        if checked {
                            if !editor.draft.allowed_users.contains(&u.id) {
                                editor.draft.allowed_users.push(u.id.clone());
                            }
                        } else {
                            editor.draft.allowed_users.retain(|id| id != &u.id);
                        }
                    }
                }

                if let Some(err) = &editor.validation_error {
                    ui.label(RichText::new(err).color(colors::STATUS_ERR));
                }

                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("Simpan Profil").clicked() {
                        if editor.draft.name.trim().is_empty() {
                            editor.validation_error = Some("Nama profil tidak boleh kosong.".into());
                        } else if editor.draft.protocol == ProtocolKind::WebDav
                            && editor.draft.webdav_auth_mode == WebDavAuthMode::PrefixNoAuth
                            && editor.draft.normalized_webdav_prefix().is_empty()
                        {
                            editor.validation_error = Some(
                                "Mode No-Auth + Secret Prefix memerlukan Path Prefix (misal /inbox-9x2a)."
                                    .into(),
                            );
                        } else {
                            editor.draft.bandwidth_limit_mbps =
                                editor.bw_limit_text.trim().parse::<f64>().ok().filter(|v| *v > 0.0);
                            editor.draft.ftp_external_ip = {
                                let t = editor.external_ip_text.trim();
                                if t.is_empty() {
                                    None
                                } else {
                                    Some(t.to_string())
                                }
                            };
                            action = Some(ProfileAction::SaveProfile {
                                profile: editor.draft.clone(),
                                is_new: editor.is_new,
                            });
                            close_modal = true;
                        }
                    }
                    if ui.button("Batal").clicked() {
                        close_modal = true;
                    }
                });
            });

        if close_modal {
            state.editor = None;
        }
    }

    // Modal: QR Code Instant Popup
    if let Some(pid) = state.qr_modal_profile_id.clone() {
        if let Some(profile) = profiles.iter().find(|p| p.id == pid) {
            let mut open = true;
            let url = profile.connect_url(display_ip);
            egui::Window::new(format!("QR Quick-Connect — {}", profile.name))
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    ui.vertical_centered(|ui| {
                        draw_qr_code(ui, &url, 220.0);
                        ui.add_space(8.0);
                        ui.label(RichText::new(&url).monospace().color(colors::ACCENT_CYAN));
                        ui.label(
                            RichText::new("Pindai dari HP Android untuk membuka Web Upload atau menyalin alamat.")
                                .color(colors::TEXT_MUTED)
                                .size(11.5),
                        );
                        if ui.button("Copy URL").clicked() {
                            ctx.copy_text(url.clone());
                        }
                    });
                });
            if !open {
                state.qr_modal_profile_id = None;
            }
        } else {
            state.qr_modal_profile_id = None;
        }
    }

    // Modal: X-plore Android Mini Configuration Guide
    if let Some(pid) = state.guide_modal_profile_id.clone() {
        if let Some(profile) = profiles.iter().find(|p| p.id == pid) {
            let mut open = true;
            let host = if profile.bind_ip == "0.0.0.0" {
                display_ip
            } else {
                &profile.bind_ip
            };
            let first_user = profile
                .allowed_users
                .first()
                .and_then(|uid| users.iter().find(|u| &u.id == uid))
                .map(|u| u.username.as_str())
                .unwrap_or("admin");

            egui::Window::new(format!("Panduan Klien X-plore — {}", profile.name))
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .default_width(420.0)
                .show(ctx, |ui| {
                    ui.label(
                        RichText::new("Parameter tepat untuk diisi di X-plore File Manager (Android):")
                            .color(colors::TEXT_MUTED),
                    );
                    ui.add_space(6.0);
                    glass_subpanel(ui, |ui| {
                        match profile.protocol {
                            ProtocolKind::WebDav => {
                                ui.monospace("Server Type : WebDAV");
                                ui.monospace(format!("Server URL  : {}", profile.connect_url(display_ip)));
                                ui.monospace(format!("Host        : {}", host));
                                ui.monospace(format!("Port        : {}", profile.port));
                                ui.monospace(format!(
                                    "Path        : {}",
                                    if profile.normalized_webdav_prefix().is_empty() {
                                        "/".to_string()
                                    } else {
                                        profile.normalized_webdav_prefix()
                                    }
                                ));
                                ui.monospace(format!(
                                    "Auth Type   : {}",
                                    profile.webdav_auth_mode.label()
                                ));
                                if matches!(
                                    profile.webdav_auth_mode,
                                    WebDavAuthMode::NoAuth | WebDavAuthMode::PrefixNoAuth
                                ) {
                                    ui.monospace("Login       : Tanpa password (kosongkan di X-plore)");
                                } else {
                                    ui.monospace(format!("Username    : {}", first_user));
                                }
                            }
                            ProtocolKind::Sftp => {
                                ui.monospace("Server Type : SSH File Transfer (SFTP)");
                                ui.monospace(format!("Server      : {}", host));
                                ui.monospace(format!("Port        : {}", profile.port));
                                ui.monospace("Path        : /");
                                ui.monospace(format!("Username    : {}", first_user));
                            }
                            ProtocolKind::Ftp => {
                                ui.monospace(format!(
                                    "Server Type : {}",
                                    if profile.ftp_enable_ftps { "FTPS (Explicit TLS)" } else { "FTP" }
                                ));
                                ui.monospace(format!("Server      : {}", host));
                                ui.monospace(format!("Port        : {}", profile.port));
                                ui.monospace("Mode        : Passive (PASV)");
                                ui.monospace(format!(
                                    "Passive Pts : {}-{}",
                                    profile.ftp_passive_start, profile.ftp_passive_end
                                ));
                                ui.monospace(format!("Username    : {}", first_user));
                            }
                        }
                    });
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("Tips Cross-Gateway: Pastikan tombol Firewall di tab 'Firewall & Net' sudah diaktifkan (remoteip=any).")
                            .color(colors::STATUS_WARN)
                            .size(11.5),
                    );
                });
            if !open {
                state.guide_modal_profile_id = None;
            }
        } else {
            state.guide_modal_profile_id = None;
        }
    }

    // Modal: Built-in Self-Test ("Uji Sendiri") Diagnostics
    if state.selftest_open {
        let mut open = true;
        egui::Window::new("Hasil Uji Sendiri (Self-Test)")
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_width(580.0)
            .show(ctx, |ui| {
                if selftest_running {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Menjalankan uji lokal, LAN, Firewall Windows, dan folder...");
                    });
                } else if let Some(report) = &state.selftest_report {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(&report.profile_name).strong().size(15.0));
                        pill_badge(
                            ui,
                            &format!("{} PASS", report.pass_count()),
                            Color32::from_rgb(16, 84, 58),
                            colors::STATUS_ON,
                        );
                        if report.warn_count() > 0 {
                            pill_badge(
                                ui,
                                &format!("{} WARN", report.warn_count()),
                                Color32::from_rgb(120, 62, 14),
                                colors::STATUS_WARN,
                            );
                        }
                        if report.fail_count() > 0 {
                            pill_badge(
                                ui,
                                &format!("{} FAIL", report.fail_count()),
                                Color32::from_rgb(127, 29, 29),
                                colors::STATUS_ERR,
                            );
                        }
                        ui.label(
                            RichText::new(format!("({})", report.timestamp))
                                .color(colors::TEXT_MUTED)
                                .size(11.5),
                        );
                    });
                    ui.label(
                        RichText::new(format!("Target URL: {}", report.tested_url))
                            .monospace()
                            .color(colors::ACCENT_CYAN)
                            .size(12.0),
                    );
                    ui.separator();

                    egui::ScrollArea::vertical()
                        .max_height(350.0)
                        .show(ui, |ui| {
                            for chk in &report.checks {
                                let (bg, fg) = match chk.level {
                                    CheckLevel::Pass => {
                                        (Color32::from_rgb(16, 84, 58), colors::STATUS_ON)
                                    }
                                    CheckLevel::Warn => {
                                        (Color32::from_rgb(120, 62, 14), colors::STATUS_WARN)
                                    }
                                    CheckLevel::Fail => {
                                        (Color32::from_rgb(127, 29, 29), colors::STATUS_ERR)
                                    }
                                };
                                glass_subpanel(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        pill_badge(ui, chk.level.label(), bg, fg);
                                        ui.label(RichText::new(&chk.title).strong());
                                    });
                                    ui.label(
                                        RichText::new(&chk.detail)
                                            .color(colors::TEXT_PRIMARY)
                                            .size(12.0),
                                    );
                                    if let Some(hint) = &chk.fix_hint {
                                        ui.label(
                                            RichText::new(format!("Saran: {}", hint))
                                                .color(colors::STATUS_WARN)
                                                .size(11.5),
                                        );
                                    }
                                });
                                ui.add_space(5.0);
                            }
                        });

                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .add(glass_accent_button("Uji Ulang", colors::ACCENT_CYAN))
                            .clicked()
                        {
                            action = Some(ProfileAction::RunSelfTest(report.profile_id.clone()));
                        }
                        if report.protocol == ProtocolKind::WebDav
                            && ui
                                .add(glass_accent_button("Buka di Browser PC", colors::ACCENT_TEAL))
                                .clicked()
                        {
                            if let Some(p) = profiles.iter().find(|p| p.id == report.profile_id) {
                                action = Some(ProfileAction::OpenInBrowser(
                                    p.connect_url("127.0.0.1"),
                                ));
                            }
                        }
                        if report.needs_firewall_fix {
                            if ui
                                .add_enabled(
                                    !firewall_busy,
                                    glass_accent_button(
                                        if firewall_busy {
                                            "Memproses UAC..."
                                        } else {
                                            "Buka Firewall Windows"
                                        },
                                        colors::STATUS_ON,
                                    ),
                                )
                                .clicked()
                            {
                                action =
                                    Some(ProfileAction::ApplyFirewall(report.profile_id.clone()));
                            }
                            if ui.button("Copy Perintah Admin").clicked() {
                                if let Some(p) = profiles.iter().find(|p| p.id == report.profile_id)
                                {
                                    let exe = std::env::current_exe().ok();
                                    let cmds = crate::network::firewall::build_manual_admin_commands(
                                        p,
                                        exe.as_deref(),
                                    );
                                    ctx.copy_text(cmds);
                                    state.copied_toast = Some((
                                        "Perintah netsh disalin! Paste di CMD (Run as Administrator).".to_string(),
                                        std::time::Instant::now(),
                                    ));
                                }
                            }
                        }
                    });
                } else {
                    ui.label("Belum ada hasil uji.");
                }
            });
        if !open {
            state.selftest_open = false;
        }
    }

    action
}

fn summarize_profile_mounts(profile: &ServerProfile, users: &[UserAccount]) -> String {
    let matched: Vec<&UserAccount> = users
        .iter()
        .filter(|u| profile.allowed_users.is_empty() || profile.allowed_users.contains(&u.id))
        .collect();
    let total_mounts: usize = matched.iter().map(|u| u.mounts.len()).sum();
    if total_mounts == 1 {
        if let Some(m) = matched.first().and_then(|u| u.mounts.first()) {
            return format!("Root: {} ({})", m.host_path, m.virtual_path);
        }
    }
    format!("Users: {} | Virtual Mounts: {}", matched.len(), total_mounts)
}

fn draw_qr_code(ui: &mut egui::Ui, data: &str, size_px: f32) {
    let Ok(code) = QrCode::new(data.as_bytes()) else {
        ui.label("Gagal membuat QR Code");
        return;
    };
    let width = code.width();
    let quiet = 2usize;
    let total_modules = width + quiet * 2;
    let cell = size_px / total_modules as f32;

    let (rect, _) = ui.allocate_exact_size(egui::vec2(size_px, size_px), egui::Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(8), Color32::WHITE);

    for y in 0..width {
        for x in 0..width {
            if code[(x, y)] == qrcode::Color::Dark {
                let min = egui::pos2(
                    rect.min.x + (x + quiet) as f32 * cell,
                    rect.min.y + (y + quiet) as f32 * cell,
                );
                let max = egui::pos2(min.x + cell + 0.5, min.y + cell + 0.5);
                painter.rect_filled(egui::Rect::from_min_max(min, max), 0.0, Color32::BLACK);
            }
        }
    }
}
