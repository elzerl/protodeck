use egui::{CornerRadius, RichText};

use crate::core::telemetry::{LogEntry, LogLevel, TelemetryHub};
use crate::ui::colors;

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

pub fn render_logs_view(
    ui: &mut egui::Ui,
    state: &mut LogsViewState,
    telemetry: &TelemetryHub,
) {
    ui.horizontal(|ui| {
        ui.heading(RichText::new("TRANSFER HISTORY & ACTIVITY LOGS").color(colors::TEXT_PRIMARY));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("Clear").clicked() {
                telemetry.clear_logs();
            }
            if ui.button("Export .LOG").clicked() {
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
            if ui.button("Export .CSV").clicked() {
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

    ui.horizontal(|ui| {
        ui.label("Cari:");
        ui.add(
            egui::TextEdit::singleline(&mut state.search_query)
                .desired_width(220.0)
                .hint_text("IP, username, file..."),
        );
        ui.checkbox(&mut state.show_info, "Info");
        ui.checkbox(&mut state.show_auth, "Auth");
        ui.checkbox(&mut state.show_transfer, "Transfer");
        ui.checkbox(&mut state.show_warn, "Warn");
        ui.checkbox(&mut state.show_error, "Error");
    });

    if let Some(status) = &state.export_status {
        ui.label(RichText::new(status).color(colors::STATUS_ON).size(12.0));
    }

    ui.add_space(4.0);

    let logs: Vec<LogEntry> = telemetry.get_logs();
    let query_lower = state.search_query.to_ascii_lowercase();

    egui::Frame::new()
        .fill(egui::Color32::from_rgb(11, 17, 32))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::same(10))
        .show(ui, |ui| {
            egui::ScrollArea::vertical()
                .stick_to_bottom(true)
                .show(ui, |ui| {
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
}
