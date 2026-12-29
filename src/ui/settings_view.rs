use egui::RichText;
use std::path::Path;

use crate::config::models::GeneralConfig;
use crate::ui::{colors, glass_card, glass_subpanel, section_header};

pub enum SettingsAction {
    SaveGeneral(GeneralConfig),
    ToggleWindowsStartup(bool),
}

pub fn render_settings_view(
    ui: &mut egui::Ui,
    general: &mut GeneralConfig,
    data_dir: &Path,
    config_path: &Path,
    startup_status_msg: Option<&str>,
) -> Option<SettingsAction> {
    let mut action: Option<SettingsAction> = None;

    section_header(
        ui,
        "Pengaturan Sistem & Integrasi Windows",
        Some("Atur perilaku System Tray, auto-start Windows, serta lokasi penyimpanan data lokal"),
    );
    ui.add_space(12.0);

    egui::ScrollArea::vertical().show(ui, |ui| {
        glass_card(ui, Some(colors::ACCENT_CYAN), |ui| {
            ui.label(
                RichText::new("System Tray & Startup")
                    .color(colors::TEXT_PRIMARY)
                    .strong()
                    .size(14.5),
            );
            ui.add_space(8.0);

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
                    "Mulai dalam keadaan tersembunyi di System Tray (--minimized)",
                )
                .changed()
            {
                action = Some(SettingsAction::SaveGeneral(general.clone()));
            }

            if ui
                .checkbox(
                    &mut general.auto_start_windows,
                    "Jalankan otomatis saat Windows Startup (HKCU\\...\\Run --minimized)",
                )
                .changed()
            {
                action = Some(SettingsAction::ToggleWindowsStartup(
                    general.auto_start_windows,
                ));
            }

            if let Some(msg) = startup_status_msg {
                ui.add_space(4.0);
                ui.label(RichText::new(msg).color(colors::ACCENT_CYAN).size(12.0));
            }
        });

        ui.add_space(12.0);

        glass_card(ui, Some(colors::ACCENT_INDIGO), |ui| {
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
