use chrono::Local;
use egui::{Color32, RichText};
use egui_extras::{Column, TableBuilder};
use uuid::Uuid;

use crate::core::telemetry::{SessionStatus, TelemetrySnapshot};
use crate::ui::{colors, pill_badge};

pub fn render_monitor_view(
    ui: &mut egui::Ui,
    snapshot: &TelemetrySnapshot,
) -> Option<Uuid> {
    let mut kick_id: Option<Uuid> = None;

    ui.horizontal(|ui| {
        ui.heading(RichText::new("LIVE CONNECTION MONITOR").color(colors::TEXT_PRIMARY));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            pill_badge(
                ui,
                &format!("Down: {:.2} MB/s", snapshot.total_down_mbps),
                Color32::from_rgb(12, 74, 110),
                colors::ACCENT_CYAN,
            );
            pill_badge(
                ui,
                &format!("Up: {:.2} MB/s", snapshot.total_up_mbps),
                Color32::from_rgb(22, 101, 52),
                colors::STATUS_ON,
            );
            pill_badge(
                ui,
                &format!("Active: {}", snapshot.active_connections),
                colors::BG_CARD,
                colors::TEXT_PRIMARY,
            );
        });
    });

    ui.add_space(8.0);

    if snapshot.sessions.is_empty() {
        ui.label(
            RichText::new("Tidak ada klien aktif saat ini. Sesi WebDAV, SFTP, dan FTP akan muncul otomatis di sini secara real-time.")
                .color(colors::TEXT_MUTED),
        );
        return None;
    }

    TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::initial(125.0).at_least(90.0))
        .column(Column::initial(80.0))
        .column(Column::initial(95.0))
        .column(Column::initial(95.0))
        .column(Column::remainder().at_least(140.0))
        .column(Column::initial(105.0))
        .column(Column::initial(75.0))
        .column(Column::initial(75.0))
        .header(24.0, |mut header| {
            header.col(|ui| {
                ui.strong("IP Klien");
            });
            header.col(|ui| {
                ui.strong("Protokol");
            });
            header.col(|ui| {
                ui.strong("Username");
            });
            header.col(|ui| {
                ui.strong("Status");
            });
            header.col(|ui| {
                ui.strong("File Aktif");
            });
            header.col(|ui| {
                ui.strong("Kecepatan");
            });
            header.col(|ui| {
                ui.strong("Durasi");
            });
            header.col(|ui| {
                ui.strong("Aksi");
            });
        })
        .body(|mut body| {
            let now = Local::now();
            for s in &snapshot.sessions {
                body.row(28.0, |mut row| {
                    row.col(|ui| {
                        ui.monospace(s.client_ip.to_string());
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
                                (Color32::from_rgb(22, 101, 52), Color32::WHITE)
                            }
                            SessionStatus::Downloading => {
                                (Color32::from_rgb(12, 74, 110), colors::ACCENT_CYAN)
                            }
                            SessionStatus::Idle => (colors::BG_CARD, colors::TEXT_MUTED),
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
                            .small_button(RichText::new("Kick").color(colors::STATUS_ERR))
                            .clicked()
                        {
                            kick_id = Some(s.id);
                        }
                    });
                });
            }
        });

    kick_id
}
