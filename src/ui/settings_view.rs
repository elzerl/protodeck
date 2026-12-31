use egui::{Color32, RichText};
use std::path::Path;

use crate::config::models::GeneralConfig;
use crate::network::firewall::WindowsStartupStatus;
use crate::network::updater::{UpdateCheckResult, CURRENT_VERSION, GITHUB_REPO, REPO_HTML_URL};
use crate::ui::{
    colors, glass_accent_button, glass_card, glass_small_button, glass_subpanel, pill_badge,
    section_header, version_tag,
};

pub enum SettingsAction {
    SaveGeneral(GeneralConfig),
    ToggleWindowsStartup(bool),
    SyncWindowsStartup,
    EnableMasterPassword {
        new_password: String,
    },
    ChangeMasterPassword {
        current_password: String,
        new_password: String,
    },
    DisableMasterPassword {
        current_password: String,
    },
    LockNow,
    CheckForUpdates,
    InstallUpdateNow,
    OpenGithubRepo(String),
}

#[derive(Default)]
pub struct SettingsViewState {
    pub current_master_pw: String,
    pub new_master_pw: String,
    pub confirm_master_pw: String,
    pub show_master_pw: bool,
    pub master_pw_msg: Option<(String, bool)>,
}

#[derive(Debug, Clone, Default)]
pub struct UpdaterUiState {
    pub checking: bool,
    pub downloading: bool,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub last_result: Option<UpdateCheckResult>,
    pub status_message: Option<String>,
    pub is_error: bool,
}

#[allow(clippy::too_many_arguments)]
pub fn render_settings_view(
    ui: &mut egui::Ui,
    state: &mut SettingsViewState,
    general: &mut GeneralConfig,
    updater: &UpdaterUiState,
    startup_status: &WindowsStartupStatus,
    data_dir: &Path,
    config_path: &Path,
    startup_status_msg: Option<&str>,
) -> Option<SettingsAction> {
    let mut action: Option<SettingsAction> = None;

    section_header(
        ui,
        "Pengaturan Sistem, Keamanan & Update",
        Some("Atur Master Password, pembaruan otomatis GitHub, System Tray, dan startup Windows"),
    );
    ui.add_space(12.0);

    egui::ScrollArea::vertical().show(ui, |ui| {
        // 1. Master Password Card
        let mp_active = general.master_password_enabled && general.master_password_hash.is_some();
        glass_card(
            ui,
            if mp_active {
                Some(colors::STATUS_ON)
            } else {
                None
            },
            |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Master Password (Kunci Aplikasi)")
                            .color(colors::TEXT_PRIMARY)
                            .strong()
                            .size(14.5),
                    );
                    pill_badge(
                        ui,
                        if mp_active { "AKTIF" } else { "NONAKTIF" },
                        if mp_active {
                            Color32::from_rgb(16, 84, 58)
                        } else {
                            Color32::from_rgb(40, 52, 74)
                        },
                        if mp_active {
                            colors::STATUS_ON
                        } else {
                            colors::TEXT_MUTED
                        },
                    );
                    if mp_active {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .add(glass_small_button("Kunci Sekarang", Some(colors::ACCENT_CYAN)))
                                .clicked()
                            {
                                action = Some(SettingsAction::LockNow);
                            }
                        });
                    }
                });
                ui.label(
                    RichText::new("Minta Master Password (hash Argon2id) setiap kali jendela ProtoDeck dibuka. Server Auto-Start tetap berjalan normal di latar belakang.")
                        .color(colors::TEXT_MUTED)
                        .size(12.0),
                );
                ui.add_space(8.0);

                glass_subpanel(ui, |ui| {
                    egui::Grid::new("master_pw_grid")
                        .num_columns(2)
                        .spacing([12.0, 8.0])
                        .show(ui, |ui| {
                            if mp_active {
                                ui.label("Password Saat Ini:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.current_master_pw)
                                        .password(!state.show_master_pw)
                                        .desired_width(240.0)
                                        .hint_text("Wajib untuk ubah/nonaktifkan"),
                                );
                                ui.end_row();
                            }

                            ui.label(if mp_active {
                                "Password Baru:"
                            } else {
                                "Master Password:"
                            });
                            ui.add(
                                egui::TextEdit::singleline(&mut state.new_master_pw)
                                    .password(!state.show_master_pw)
                                    .desired_width(240.0)
                                    .hint_text("Minimal 4 karakter"),
                            );
                            ui.end_row();

                            ui.label("Konfirmasi Password:");
                            ui.add(
                                egui::TextEdit::singleline(&mut state.confirm_master_pw)
                                    .password(!state.show_master_pw)
                                    .desired_width(240.0)
                                    .hint_text("Ulangi password baru"),
                            );
                            ui.end_row();
                        });

                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.checkbox(&mut state.show_master_pw, "Tampilkan karakter");
                        ui.add_space(8.0);
                        if !mp_active {
                            if ui
                                .add(glass_accent_button(
                                    "Aktifkan Master Password",
                                    colors::ACCENT_CYAN,
                                ))
                                .clicked()
                            {
                                if state.new_master_pw.len() < 4 {
                                    state.master_pw_msg = Some((
                                        "Master Password minimal 4 karakter.".to_string(),
                                        true,
                                    ));
                                } else if state.new_master_pw != state.confirm_master_pw {
                                    state.master_pw_msg = Some((
                                        "Konfirmasi password tidak cocok.".to_string(),
                                        true,
                                    ));
                                } else {
                                    action = Some(SettingsAction::EnableMasterPassword {
                                        new_password: state.new_master_pw.clone(),
                                    });
                                }
                            }
                        } else {
                            if ui
                                .add(glass_accent_button(
                                    "Ubah Master Password",
                                    colors::ACCENT_CYAN,
                                ))
                                .clicked()
                            {
                                if state.current_master_pw.is_empty() {
                                    state.master_pw_msg = Some((
                                        "Masukkan password saat ini terlebih dahulu.".to_string(),
                                        true,
                                    ));
                                } else if state.new_master_pw.len() < 4 {
                                    state.master_pw_msg = Some((
                                        "Password baru minimal 4 karakter.".to_string(),
                                        true,
                                    ));
                                } else if state.new_master_pw != state.confirm_master_pw {
                                    state.master_pw_msg = Some((
                                        "Konfirmasi password baru tidak cocok.".to_string(),
                                        true,
                                    ));
                                } else {
                                    action = Some(SettingsAction::ChangeMasterPassword {
                                        current_password: state.current_master_pw.clone(),
                                        new_password: state.new_master_pw.clone(),
                                    });
                                }
                            }
                            if ui
                                .add(glass_accent_button("Nonaktifkan", colors::STATUS_ERR))
                                .clicked()
                            {
                                if state.current_master_pw.is_empty() {
                                    state.master_pw_msg = Some((
                                        "Masukkan password saat ini untuk menonaktifkan."
                                            .to_string(),
                                        true,
                                    ));
                                } else {
                                    action = Some(SettingsAction::DisableMasterPassword {
                                        current_password: state.current_master_pw.clone(),
                                    });
                                }
                            }
                        }
                    });

                    if let Some((msg, is_err)) = &state.master_pw_msg {
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(msg)
                                .color(if *is_err {
                                    colors::STATUS_ERR
                                } else {
                                    colors::STATUS_ON
                                })
                                .size(12.0),
                        );
                    }
                });
            },
        );

        ui.add_space(12.0);

        // 2. GitHub Auto-Update Card
        let update_available = updater
            .last_result
            .as_ref()
            .map(|r| r.update_available)
            .unwrap_or(false);
        glass_card(
            ui,
            if update_available {
                Some(colors::ACCENT_CYAN)
            } else {
                None
            },
            |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("Pembaruan Aplikasi (GitHub Auto-Update)")
                            .color(colors::TEXT_PRIMARY)
                            .strong()
                            .size(14.5),
                    );
                    version_tag(ui, &format!("v{}", CURRENT_VERSION));
                    if let Some(res) = &updater.last_result {
                        if res.update_available {
                            pill_badge(
                                ui,
                                &format!("TERSEDIA v{}", res.latest_version),
                                Color32::from_rgb(24, 52, 92),
                                colors::ACCENT_CYAN,
                            );
                        } else {
                            pill_badge(
                                ui,
                                "VERSI TERBARU",
                                Color32::from_rgb(16, 84, 58),
                                colors::STATUS_ON,
                            );
                        }
                    }
                });

                ui.label(
                    RichText::new(format!(
                        "Distributor: Elzerl Studio  |  Sinkron langsung ke github.com/{} (verifikasi SHA-256 otomatis).",
                        GITHUB_REPO
                    ))
                    .color(colors::TEXT_MUTED)
                    .size(12.0),
                );
                ui.add_space(8.0);

                if ui
                    .checkbox(
                        &mut general.auto_check_updates,
                        "Cek pembaruan otomatis dari GitHub saat aplikasi dibuka",
                    )
                    .changed()
                {
                    action = Some(SettingsAction::SaveGeneral(general.clone()));
                }
                if ui
                    .checkbox(
                        &mut general.auto_install_updates,
                        "Auto-Update otomatis (unduh, verifikasi SHA-256, ganti .exe & restart otomatis saat versi baru ditemukan)",
                    )
                    .changed()
                {
                    action = Some(SettingsAction::SaveGeneral(general.clone()));
                }

                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(
                            !updater.checking && !updater.downloading,
                            glass_accent_button(
                                if updater.checking {
                                    "Mengecek GitHub..."
                                } else {
                                    "Check for Updates"
                                },
                                colors::ACCENT_CYAN,
                            ),
                        )
                        .clicked()
                    {
                        action = Some(SettingsAction::CheckForUpdates);
                    }

                    if update_available {
                        let ver = updater
                            .last_result
                            .as_ref()
                            .map(|r| r.latest_version.as_str())
                            .unwrap_or("terbaru");
                        if ui
                            .add_enabled(
                                !updater.downloading,
                                glass_accent_button(
                                    &if updater.downloading {
                                        "Mengunduh Update...".to_string()
                                    } else {
                                        format!("Update Sekarang (v{})", ver)
                                    },
                                    colors::STATUS_ON,
                                ),
                            )
                            .clicked()
                        {
                            action = Some(SettingsAction::InstallUpdateNow);
                        }
                    }

                    if ui.add(glass_small_button("Buka GitHub", None)).clicked() {
                        action = Some(SettingsAction::OpenGithubRepo(REPO_HTML_URL.to_string()));
                    }
                });

                if updater.downloading {
                    ui.add_space(8.0);
                    let frac = updater
                        .total_bytes
                        .filter(|&t| t > 0)
                        .map(|t| (updater.downloaded_bytes as f32 / t as f32).clamp(0.0, 1.0))
                        .unwrap_or(0.0);
                    let dl_mb = updater.downloaded_bytes as f64 / (1024.0 * 1024.0);
                    let label = match updater.total_bytes {
                        Some(t) if t > 0 => format!(
                            "{:.0}% ({:.2} / {:.2} MB)",
                            frac * 100.0,
                            dl_mb,
                            t as f64 / (1024.0 * 1024.0)
                        ),
                        _ => format!("Mengunduh {:.2} MB...", dl_mb),
                    };
                    ui.add(egui::ProgressBar::new(frac).text(label).animate(true));
                }

                if let Some(msg) = &updater.status_message {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(msg)
                            .color(if updater.is_error {
                                colors::STATUS_ERR
                            } else {
                                colors::TEXT_SECONDARY
                            })
                            .size(12.0),
                    );
                }
            },
        );

        ui.add_space(12.0);

        // 3. System Tray & Startup
        let startup_healthy =
            startup_status.registered && startup_status.path_matches_current_exe && !startup_status.disabled_by_task_manager;
        let startup_issue = startup_status.supported
            && ((general.auto_start_windows && !startup_healthy)
                || startup_status.disabled_by_task_manager
                || (startup_status.registered && !startup_status.path_matches_current_exe));

        glass_card(
            ui,
            if startup_issue {
                Some(colors::STATUS_WARN)
            } else if general.auto_start_windows && startup_healthy {
                Some(colors::STATUS_ON)
            } else {
                None
            },
            |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("System Tray & Startup")
                            .color(colors::TEXT_PRIMARY)
                            .strong()
                            .size(14.5),
                    );
                    if startup_status.supported {
                        if startup_healthy {
                            pill_badge(
                                ui,
                                "STARTUP OK",
                                Color32::from_rgb(16, 84, 58),
                                colors::STATUS_ON,
                            );
                        } else if startup_issue {
                            pill_badge(
                                ui,
                                "PERLU SINKRON",
                                Color32::from_rgb(92, 64, 16),
                                colors::STATUS_WARN,
                            );
                        } else {
                            pill_badge(
                                ui,
                                "NONAKTIF",
                                Color32::from_rgb(40, 52, 74),
                                colors::TEXT_MUTED,
                            );
                        }
                    }
                });
                ui.add_space(6.0);

                if ui
                    .checkbox(
                        &mut general.minimize_to_tray,
                        "Minimize ke System Tray saat jendela ditutup (X) tanpa memutus server aktif",
                    )
                    .changed()
                {
                    action = Some(SettingsAction::SaveGeneral(general.clone()));
                }

                if ui
                    .checkbox(
                        &mut general.start_minimized,
                        "Mulai tersembunyi di System Tray (--minimized)",
                    )
                    .changed()
                {
                    action = Some(SettingsAction::SaveGeneral(general.clone()));
                }

                if ui
                    .checkbox(
                        &mut general.auto_start_windows,
                        "Jalankan otomatis saat Windows Startup (HKCU\\...\\Run)",
                    )
                    .changed()
                {
                    action = Some(SettingsAction::ToggleWindowsStartup(
                        general.auto_start_windows,
                    ));
                }

                ui.add_space(6.0);
                glass_subpanel(ui, |ui| {
                    let status_color = if !startup_status.supported {
                        colors::TEXT_MUTED
                    } else if startup_healthy {
                        colors::STATUS_ON
                    } else if startup_issue {
                        colors::STATUS_WARN
                    } else {
                        colors::TEXT_SECONDARY
                    };
                    ui.label(
                        RichText::new(startup_status.summary())
                            .color(status_color)
                            .size(12.0),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("Mode jendela saat Startup mengikuti opsi 'Mulai tersembunyi di System Tray' di atas, dan status Windows 11 StartupApproved otomatis disinkronkan.")
                            .color(colors::TEXT_MUTED)
                            .size(11.0),
                    );
                    if startup_status.supported {
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            if ui
                                .add(glass_small_button(
                                    "Perbaiki / Sinkronkan Startup",
                                    if startup_issue {
                                        Some(colors::STATUS_WARN)
                                    } else {
                                        Some(colors::ACCENT_CYAN)
                                    },
                                ))
                                .clicked()
                            {
                                action = Some(SettingsAction::SyncWindowsStartup);
                            }
                        });
                    }
                });

                if let Some(msg) = startup_status_msg {
                    ui.add_space(6.0);
                    ui.label(RichText::new(msg).color(colors::ACCENT_CYAN).size(12.0));
                }
            },
        );

        ui.add_space(12.0);

        // 4. Data & Security Paths
        glass_card(ui, None, |ui| {
            ui.label(
                RichText::new("Lokasi Data & Keamanan Lokal")
                    .color(colors::TEXT_PRIMARY)
                    .strong()
                    .size(14.5),
            );
            ui.add_space(8.0);
            glass_subpanel(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Folder Data Aplikasi:").color(colors::TEXT_MUTED));
                    ui.monospace(
                        RichText::new(data_dir.to_string_lossy().to_string())
                            .color(colors::ACCENT_CYAN),
                    );
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("File Konfigurasi:").color(colors::TEXT_MUTED));
                    ui.monospace(
                        RichText::new(config_path.to_string_lossy().to_string())
                            .color(colors::TEXT_PRIMARY),
                    );
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("SFTP Host Key (Ed25519):").color(colors::TEXT_MUTED));
                    ui.monospace(
                        RichText::new(
                            data_dir
                                .join("sftp_host_ed25519.key")
                                .to_string_lossy()
                                .to_string(),
                        )
                        .color(colors::TEXT_PRIMARY),
                    );
                });
            });
            ui.add_space(8.0);
            ui.label(
                RichText::new("Kredensial awal bawaan (first run): username 'admin', password 'protodeck'. Disarankan mengganti password di tab Users & Folders.")
                    .color(colors::STATUS_WARN)
                    .size(12.0),
            );
        });
    });

    action
}
