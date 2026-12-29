use chrono::Local;
use egui::{Color32, RichText};
use egui_extras::{Column, TableBuilder};
use uuid::Uuid;

use crate::core::telemetry::{SessionStatus, TelemetrySnapshot};
use crate::ui::{colors, glass_card, glass_small_button, metric_glass_chip, pill_badge, section_header};

pub fn render_monitor_view(
    ui: &mut egui::Ui,
    snapshot: &TelemetrySnapshot,
) -> Option<Uuid> {
    let mut kick_id: Option<Uuid> = None;

    ui.horizontal(|ui| {
        section_header(
            ui,
            "Live Connection Monitor",
            Some("Pantau klien WebDAV, SFTP, dan FTP secara real-time lengkap dengan kecepatan transfer"),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            metric_glass_chip(
                ui,
                "DOWNLOAD",
                &format!("{:.2} MB/s", snapshot.total_down_mbps),
                colors::ACCENT_CYAN,
            );
            metric_glass_chip(
                ui,
                "UPLOAD",
                &format!("{:.2} MB/s", snapshot.total_up_mbps),
                colors::STATUS_ON,
            );
            metric_glass_chip(
                ui,
                "SESI AKTIF",
                &format!("{}", snapshot.active_connections),
                colors::ACCENT_INDIGO,
            );
        });
    });

    ui.add_space(12.0);

    if snapshot.sessions.is_empty() {
        glass_card(ui, None, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(18.0);
                ui.label(
                    RichText::new("Belum ada klien yang terhubung saat ini")
                        .color(colors::TEXT_PRIMARY)
                        .strong()
                        .size(15.0),
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Sesi aktif dari X-plore Android, browser HP, SFTP, atau FTP akan otomatis muncul di sini.")
                        .color(colors::TEXT_MUTED)
                        .size(12.5),
                );
                ui.add_space(18.0);
            });
        });
        return None;
    }

    glass_card(ui, Some(colors::ACCENT_CYAN), |ui| {
        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::initial(125.0).at_least(90.0))
            .column(Column::initial(80.0))
            .column(Column::initial(95.0))
            .column(Column::initial(100.0))
            .column(Column::remainder().at_least(140.0))
            .column(Column::initial(105.0))
            .column(Column::initial(75.0))
            .column(Column::initial(75.0))
            .header(28.0, |mut header| {
                header.col(|ui| {
                    ui.label(RichText::new("IP Klien").color(colors::TEXT_MUTED).strong());
                });
                header.col(|ui| {
                    ui.label(RichText::new("Protokol").color(colors::TEXT_MUTED).strong());
                });
                header.col(|ui| {
                    ui.label(RichText::new("Username").color(colors::TEXT_MUTED).strong());
                });
                header.col(|ui| {
                    ui.label(RichText::new("Status").color(colors::TEXT_MUTED).strong());
                });
                header.col(|ui| {
                    ui.label(RichText::new("File Aktif").color(colors::TEXT_MUTED).strong());
                });
                header.col(|ui| {
                    ui.label(RichText::new("Kecepatan").color(colors::TEXT_MUTED).strong());
                });
                header.col(|ui| {
                    ui.label(RichText::new("Durasi").color(colors::TEXT_MUTED).strong());
                });
                header.col(|ui| {
                    ui.label(RichText::new("Aksi").color(colors::TEXT_MUTED).strong());
                });
            })
            .body(|mut body| {
                let now = Local::now();
                for s in &snapshot.sessions {
                    body.row(30.0, |mut row| {
                        row.col(|ui| {
                            ui.monospace(RichText::new(s.client_ip.to_string()).color(colors::ACCENT_CYAN));
                        });
                        row.col(|ui| {
                            ui.label(s.protocol.label());
                        });
                        row.col(|ui| {
                            ui.label(&s.username);
                        });
                        row.col(|ui| {
                            let (bg, fg) = match s.status {
                                SessionStatus::Uploading => {
                                    (Color32::from_rgb(16, 84, 58), colors::STATUS_ON)
                                }
                                SessionStatus::Downloading => {
                                    (Color32::from_rgb(14, 64, 110), colors::ACCENT_CYAN)
                                }
                                SessionStatus::Idle => {
                                    (Color32::from_rgb(38, 49, 72), colors::TEXT_MUTED)
                                }
                            };
                            pill_badge(ui, s.status.label(), bg, fg);
                        });
                        row.col(|ui| {
                            ui.label(s.active_file.as_deref().unwrap_or("-"));
                        });
                        row.col(|ui| {
                            let speed_mbps = (s.speed_up_bps + s.speed_down_bps) / (1024.0 * 1024.0);
                            ui.monospace(format!("{:.2} MB/s", speed_mbps));
                        });
                        row.col(|ui| {
                            let secs = (now - s.connected_at).num_seconds().max(0);
                            ui.monospace(format!("{:02}:{:02}", secs / 60, secs % 60));
                        });
                        row.col(|ui| {
                            if ui
                                .add(glass_small_button("Kick", Some(colors::STATUS_ERR)))
                                .clicked()
                            {
                                kick_id = Some(s.id);
                            }
                        });
                    });
                }
            });
    });

    kick_id
}
