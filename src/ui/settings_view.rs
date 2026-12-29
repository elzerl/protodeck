use egui::{CornerRadius, RichText, Stroke};
use std::path::Path;

use crate::config::models::GeneralConfig;
use crate::ui::colors;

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

    ui.heading(RichText::new("PENGATURAN SISTEM & INTEGRASI WINDOWS").color(colors::TEXT_PRIMARY));
    ui.add_space(8.0);

    egui::Frame::new()
        .fill(colors::BG_CARD)
        .stroke(Stroke::new(1.0_f32, colors::BORDER))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::same(14))
        .show(ui, |ui| {
            ui.label(RichText::new("System Tray & Startup").strong().size(14.0));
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
                ui.label(RichText::new(msg).color(colors::ACCENT_CYAN).size(12.0));
            }
        });

    ui.add_space(10.0);

    egui::Frame::new()
        .fill(colors::BG_CARD)
        .stroke(Stroke::new(1.0_f32, colors::BORDER))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::same(14))
        .show(ui, |ui| {
            ui.label(RichText::new("Lokasi Data & Keamanan Lokal").strong().size(14.0));
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label("Folder Data Aplikasi:");
                ui.monospace(data_dir.to_string_lossy().to_string());
            });
            ui.horizontal(|ui| {
                ui.label("File Konfigurasi:");
                ui.monospace(config_path.to_string_lossy().to_string());
            });
            ui.horizontal(|ui| {
                ui.label("SFTP Host Key (Ed25519):");
                ui.monospace(
                    data_dir
                        .join("sftp_host_ed25519.key")
                        .to_string_lossy()
                        .to_string(),
                );
            });
            ui.add_space(6.0);
            ui.label(
                RichText::new("Kredensial awal bawaan (first run): username 'admin', password 'protodeck'. Disarankan mengganti password di tab Users & Folders.")
                    .color(colors::STATUS_WARN)
                    .size(12.0),
            );
        });

    action
}
