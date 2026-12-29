use egui::RichText;

use crate::core::telemetry::{LogEntry, LogLevel, TelemetryHub};
use crate::ui::{
    colors, glass_accent_button, glass_card, glass_subpanel, section_header,
};

pub struct LogsViewState {
    pub search_query: String,
    pub show_info: bool,
    pub show_auth: bool,
    pub show_transfer: bool,
    pub show_warn: bool,
    pub show_error: bool,
    pub export_status: Option<String>,
}

impl Default for LogsViewState {
    fn default() -> Self {
        Self {
            search_query: String::new(),
            show_info: true,
            show_auth: true,
            show_transfer: true,
            show_warn: true,
            show_error: true,
            export_status: None,
        }
    }
}

fn retention_label(mins: u64) -> &'static str {
    match mins {
        0 => "Nonaktif (Manual)",
        15 => "Tiap 15 menit",
        30 => "Tiap 30 menit",
        60 => "Tiap 1 jam",
        360 => "Tiap 6 jam",
        1440 => "Tiap 24 jam",
        _ => "Kustom",
    }
}

/// Renders Activity Logs with search, level filters, export, and configurable auto-cleanup cycle.
/// Returns `Some(new_retention_minutes)` if the user changed the auto-cleanup interval.
pub fn render_logs_view(
    ui: &mut egui::Ui,
    state: &mut LogsViewState,
    telemetry: &TelemetryHub,
    log_retention_minutes: &mut u64,
) -> Option<u64> {
    let mut updated_retention = None;

    ui.horizontal(|ui| {
        section_header(
            ui,
            "Transfer History & Activity Logs",
            Some("Audit koneksi, autentikasi, transfer file, ekspor CSV/LOG, dan auto-hapus log berkala"),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .add(glass_accent_button("Clear", colors::STATUS_ERR))
                .clicked()
            {
                telemetry.clear_logs();
            }
            if ui
                .add(glass_accent_button("Export .LOG", colors::ACCENT_INDIGO))
                .clicked()
            {
                if let Some(path) = rfd::FileDialog::new()
                    .set_file_name("protodeck_activity.log")
                    .add_filter("Log File", &["log", "txt"])
                    .save_file()
                {
                    match std::fs::write(&path, telemetry.export_logs_text()) {
                        Ok(_) => {
                            state.export_status =
                                Some(format!("Diekspor ke {}", path.display()));
                        }
                        Err(e) => {
                            state.export_status = Some(format!("Gagal ekspor: {}", e));
                        }
                    }
                }
            }
            if ui
                .add(glass_accent_button("Export .CSV", colors::ACCENT_CYAN))
                .clicked()
            {
                if let Some(path) = rfd::FileDialog::new()
                    .set_file_name("protodeck_activity.csv")
                    .add_filter("CSV File", &["csv"])
                    .save_file()
                {
                    match std::fs::write(&path, telemetry.export_logs_csv()) {
                        Ok(_) => {
                            state.export_status =
                                Some(format!("Diekspor ke {}", path.display()));
                        }
                        Err(e) => {
                            state.export_status = Some(format!("Gagal ekspor: {}", e));
                        }
                    }
                }
            }
        });
    });

    ui.add_space(10.0);

    glass_card(ui, None, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Cari:").color(colors::TEXT_MUTED));
            ui.add(
                egui::TextEdit::singleline(&mut state.search_query)
                    .desired_width(210.0)
                    .hint_text("IP, username, file..."),
            );
            ui.checkbox(&mut state.show_info, "Info");
            ui.checkbox(&mut state.show_auth, "Auth");
            ui.checkbox(&mut state.show_transfer, "Transfer");
            ui.checkbox(&mut state.show_warn, "Warn");
            ui.checkbox(&mut state.show_error, "Error");

            ui.separator();
            ui.label(RichText::new("Auto-Hapus:").color(colors::TEXT_MUTED));
            let prev_ret = *log_retention_minutes;
            egui::ComboBox::from_id_salt("log_retention_combo")
                .selected_text(retention_label(*log_retention_minutes))
                .width(126.0)
                .show_ui(ui, |ui| {
                    for mins in [0u64, 15, 30, 60, 360, 1440] {
                        ui.selectable_value(
                            log_retention_minutes,
                            mins,
                            retention_label(mins),
                        );
                    }
                });
            if *log_retention_minutes != prev_ret {
                updated_retention = Some(*log_retention_minutes);
            }
        });

        if let Some(status) = &state.export_status {
            ui.add_space(4.0);
            ui.label(RichText::new(status).color(colors::STATUS_ON).size(12.0));
        }

        ui.add_space(8.0);

        let logs: Vec<LogEntry> = telemetry.get_logs();
        let query_lower = state.search_query.to_ascii_lowercase();

        glass_subpanel(ui, |ui| {
            egui::ScrollArea::vertical()
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    if logs.is_empty() {
                        ui.label(
                            RichText::new("Belum ada aktivitas tercatat.")
                                .color(colors::TEXT_MUTED)
                                .size(12.0),
                        );
                    }
                    for entry in logs.iter() {
                        let visible = match entry.level {
                            LogLevel::Info => state.show_info,
                            LogLevel::Auth => state.show_auth,
                            LogLevel::Transfer => state.show_transfer,
                            LogLevel::Warn => state.show_warn,
                            LogLevel::Error => state.show_error,
                        };
                        if !visible {
                            continue;
                        }
                        if !query_lower.is_empty() {
                            let ip_match = entry
                                .client_ip
                                .as_deref()
                                .map(|ip| ip.to_ascii_lowercase().contains(&query_lower))
                                .unwrap_or(false);
                            if !entry.message.to_ascii_lowercase().contains(&query_lower) && !ip_match
                            {
                                continue;
                            }
                        }

                        let level_color = match entry.level {
                            LogLevel::Info => colors::ACCENT_CYAN,
                            LogLevel::Auth => colors::STATUS_AUTH,
                            LogLevel::Transfer => colors::STATUS_ON,
                            LogLevel::Warn => colors::STATUS_WARN,
                            LogLevel::Error => colors::STATUS_ERR,
                        };

                        ui.horizontal_wrapped(|ui| {
                            ui.monospace(
                                RichText::new(entry.timestamp.format("%H:%M:%S").to_string())
                                    .color(colors::TEXT_MUTED)
                                    .size(12.0),
                            );
                            ui.monospace(
                                RichText::new(format!("[{:5}]", entry.level.label()))
                                    .color(level_color)
                                    .strong()
                                    .size(12.0),
                            );
                            if let Some(proto) = entry.protocol {
                                ui.monospace(
                                    RichText::new(format!("[{}]", proto.label()))
                                        .color(colors::TEXT_MUTED)
                                        .size(12.0),
                                );
                            }
                            if let Some(ip) = &entry.client_ip {
                                ui.monospace(
                                    RichText::new(format!("[{}]", ip))
                                        .color(colors::TEXT_MUTED)
                                        .size(12.0),
                                );
                            }
                            ui.monospace(
                                RichText::new(&entry.message)
                                    .color(colors::TEXT_PRIMARY)
                                    .size(12.0),
                            );
                        });
                    }
                });
        });
    });

    updated_retention
}
