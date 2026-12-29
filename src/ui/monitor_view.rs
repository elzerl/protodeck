use chrono::Local;
use egui::{Color32, CornerRadius, Pos2, Rect, RichText, Stroke};
use egui_extras::{Column, TableBuilder};
use uuid::Uuid;

use crate::core::telemetry::{SessionStatus, TelemetrySnapshot};
use crate::ui::{
    colors, glass_card, glass_small_button, glass_subpanel, pill_badge, section_header,
    status_dot_glow,
};

pub enum MonitorAction {
    KickSession(Uuid),
    KickAll,
    ClearRecent,
}

pub fn render_monitor_view(
    ui: &mut egui::Ui,
    snapshot: &TelemetrySnapshot,
) -> Option<MonitorAction> {
    let mut action: Option<MonitorAction> = None;

    ui.horizontal(|ui| {
        section_header(
            ui,
            "Live Connection Monitor",
            Some("Pantau bandwidth real-time, sesi aktif, serta klien WebDAV, SFTP, dan FTP yang terhubung"),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if !snapshot.recent_clients.is_empty()
                && ui
                    .add(glass_small_button("Bersihkan Riwayat", None))
                    .clicked()
            {
                action = Some(MonitorAction::ClearRecent);
            }
            if !snapshot.sessions.is_empty()
                && ui
                    .add(glass_small_button("Kick Semua", Some(colors::STATUS_ERR)))
                    .clicked()
            {
                action = Some(MonitorAction::KickAll);
            }
        });
    });

    ui.add_space(12.0);

    egui::ScrollArea::vertical().show(ui, |ui| {
        // 1. 4-Column Frosted Glass KPI Strip
        ui.columns(4, |cols| {
            kpi_card(
                &mut cols[0],
                "SESI STREAMING",
                &format!("{} aktif", snapshot.active_connections),
                "Koneksi sedang berjalan",
                if snapshot.active_connections > 0 {
                    colors::STATUS_ON
                } else {
                    colors::TEXT_PRIMARY
                },
                snapshot.active_connections > 0,
            );
            kpi_card(
                &mut cols[1],
                "UPLOAD (MASUK)",
                &format!("{:.2} MB/s", snapshot.total_up_mbps),
                &format!("Total: {}", fmt_bytes(snapshot.total_up_bytes)),
                colors::STATUS_ON,
                snapshot.total_up_mbps > 0.01,
            );
            kpi_card(
                &mut cols[2],
                "DOWNLOAD (KELUAR)",
                &format!("{:.2} MB/s", snapshot.total_down_mbps),
                &format!("Total: {}", fmt_bytes(snapshot.total_down_bytes)),
                colors::ACCENT_CYAN,
                snapshot.total_down_mbps > 0.01,
            );
            kpi_card(
                &mut cols[3],
                "KLIEN TERDETEKSI",
                &format!("{} perangkat", snapshot.recent_clients.len()),
                "Aktif 5 menit terakhir",
                colors::TEXT_PRIMARY,
                !snapshot.recent_clients.is_empty(),
            );
        });

        ui.add_space(12.0);

        // 2. Real-Time Throughput Sparkline Graph
        glass_card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Grafik Trafik Real-Time (30 Detik Terakhir)")
                        .color(colors::TEXT_PRIMARY)
                        .strong()
                        .size(14.0),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    pill_badge(
                        ui,
                        &format!("Down {:.2} MB/s", snapshot.total_down_mbps),
                        Color32::from_rgb(24, 48, 84),
                        colors::ACCENT_CYAN,
                    );
                    pill_badge(
                        ui,
                        &format!("Up {:.2} MB/s", snapshot.total_up_mbps),
                        Color32::from_rgb(16, 72, 52),
                        colors::STATUS_ON,
                    );
                });
            });
            ui.add_space(8.0);
            paint_throughput_chart(ui, &snapshot.speed_history, 118.0);
        });

        ui.add_space(12.0);

        // 3. Active Streaming Sessions Table
        glass_card(
            ui,
            if snapshot.sessions.is_empty() {
                None
            } else {
                Some(colors::STATUS_ON)
            },
            |ui| {
                ui.horizontal(|ui| {
                    status_dot_glow(
                        ui,
                        if snapshot.sessions.is_empty() {
                            colors::STATUS_OFF
                        } else {
                            colors::STATUS_ON
                        },
                        !snapshot.sessions.is_empty(),
                    );
                    ui.label(
                        RichText::new(format!(
                            "Sesi Transfer Aktif ({})",
                            snapshot.sessions.len()
                        ))
                        .color(colors::TEXT_PRIMARY)
                        .strong()
                        .size(14.0),
                    );
                });
                ui.add_space(6.0);

                if snapshot.sessions.is_empty() {
                    glass_subpanel(ui, |ui| {
                        ui.label(
                            RichText::new("Belum ada transfer/koneksi persisten yang sedang berjalan saat ini. Saat file diunggah/diunduh atau klien SFTP/FTP terhubung, detail sesi & tombol Kick akan tampil di sini.")
                                .color(colors::TEXT_MUTED)
                                .size(12.0),
                        );
                    });
                } else {
                    TableBuilder::new(ui)
                        .id_salt("live_active_sessions_table")
                        .striped(true)
                        .resizable(true)
                        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                        .column(Column::initial(120.0).at_least(90.0))
                        .column(Column::initial(78.0))
                        .column(Column::initial(90.0))
                        .column(Column::initial(98.0))
                        .column(Column::remainder().at_least(130.0))
                        .column(Column::initial(95.0))
                        .column(Column::initial(65.0))
                        .column(Column::initial(68.0))
                        .header(26.0, |mut header| {
                            for h in [
                                "IP Klien",
                                "Protokol",
                                "User",
                                "Status",
                                "File Aktif",
                                "Kecepatan",
                                "Durasi",
                                "Aksi",
                            ] {
                                header.col(|ui| {
                                    ui.label(
                                        RichText::new(h)
                                            .color(colors::TEXT_MUTED)
                                            .strong()
                                            .size(11.5),
                                    );
                                });
                            }
                        })
                        .body(|mut body| {
                            let now = Local::now();
                            for s in &snapshot.sessions {
                                body.row(30.0, |mut row| {
                                    row.col(|ui| {
                                        ui.monospace(
                                            RichText::new(s.client_ip.to_string())
                                                .color(colors::ACCENT_CYAN),
                                        );
                                    });
                                    row.col(|ui| {
                                        pill_badge(
                                            ui,
                                            s.protocol.label(),
                                            Color32::from_rgb(30, 38, 52),
                                            colors::TEXT_SECONDARY,
                                        );
                                    });
                                    row.col(|ui| {
                                        ui.label(&s.username);
                                    });
                                    row.col(|ui| {
                                        let (bg, fg) = match s.status {
                                            SessionStatus::Uploading => {
                                                (Color32::from_rgb(16, 84, 58), colors::STATUS_ON)
                                            }
                                            SessionStatus::Downloading => (
                                                Color32::from_rgb(24, 52, 92),
                                                colors::ACCENT_CYAN,
                                            ),
                                            SessionStatus::Idle => (
                                                Color32::from_rgb(38, 49, 72),
                                                colors::TEXT_MUTED,
                                            ),
                                        };
                                        pill_badge(ui, s.status.label(), bg, fg);
                                    });
                                    row.col(|ui| {
                                        ui.label(s.active_file.as_deref().unwrap_or("-"));
                                    });
                                    row.col(|ui| {
                                        let speed_mbps = (s.speed_up_bps + s.speed_down_bps)
                                            / (1024.0 * 1024.0);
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
                                            action = Some(MonitorAction::KickSession(s.id));
                                        }
                                    });
                                });
                            }
                        });
                }
            },
        );

        ui.add_space(12.0);

        // 4. Recent Connected Clients (5-Minute Activity — ideal for stateless WebDAV / X-plore / Chrome)
        glass_card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "Perangkat & Klien Terhubung (5 Menit Terakhir — {})",
                        snapshot.recent_clients.len()
                    ))
                    .color(colors::TEXT_PRIMARY)
                    .strong()
                    .size(14.0),
                );
            });
            ui.add_space(6.0);

            if snapshot.recent_clients.is_empty() {
                glass_subpanel(ui, |ui| {
                    ui.label(
                        RichText::new("Belum ada perangkat yang mengakses server dalam 5 menit terakhir. Akses dari HP (Chrome / X-plore) atau PC lain akan tercatat otomatis di sini.")
                            .color(colors::TEXT_MUTED)
                            .size(12.0),
                    );
                });
            } else {
                TableBuilder::new(ui)
                    .id_salt("live_recent_clients_table")
                    .striped(true)
                    .resizable(true)
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                    .column(Column::initial(125.0).at_least(95.0))
                    .column(Column::initial(80.0))
                    .column(Column::initial(90.0))
                    .column(Column::initial(65.0))
                    .column(Column::initial(135.0))
                    .column(Column::remainder().at_least(130.0))
                    .column(Column::initial(90.0))
                    .header(26.0, |mut header| {
                        for h in [
                            "IP Perangkat",
                            "Protokol",
                            "User",
                            "Req",
                            "Total Up / Down",
                            "Aktivitas Terakhir",
                            "Terakhir",
                        ] {
                            header.col(|ui| {
                                ui.label(
                                    RichText::new(h)
                                        .color(colors::TEXT_MUTED)
                                        .strong()
                                        .size(11.5),
                                );
                            });
                        }
                    })
                    .body(|mut body| {
                        for rc in &snapshot.recent_clients {
                            body.row(28.0, |mut row| {
                                row.col(|ui| {
                                    ui.monospace(
                                        RichText::new(rc.client_ip.to_string())
                                            .color(colors::ACCENT_CYAN),
                                    );
                                });
                                row.col(|ui| {
                                    pill_badge(
                                        ui,
                                        rc.protocol.label(),
                                        Color32::from_rgb(30, 38, 52),
                                        colors::TEXT_SECONDARY,
                                    );
                                });
                                row.col(|ui| {
                                    ui.label(&rc.username);
                                });
                                row.col(|ui| {
                                    ui.monospace(rc.requests.to_string());
                                });
                                row.col(|ui| {
                                    ui.monospace(
                                        RichText::new(format!(
                                            "{} / {}",
                                            fmt_bytes(rc.bytes_up),
                                            fmt_bytes(rc.bytes_down)
                                        ))
                                        .size(11.5),
                                    );
                                });
                                row.col(|ui| {
                                    ui.label(rc.last_file.as_deref().unwrap_or("Browse / List"));
                                });
                                row.col(|ui| {
                                    let secs = rc.last_instant.elapsed().as_secs();
                                    let ago = if secs < 5 {
                                        "Baru saja".to_string()
                                    } else if secs < 60 {
                                        format!("{}d lalu", secs)
                                    } else {
                                        format!("{}m lalu", secs / 60)
                                    };
                                    ui.label(
                                        RichText::new(ago)
                                            .color(if secs < 15 {
                                                colors::STATUS_ON
                                            } else {
                                                colors::TEXT_MUTED
                                            })
                                            .size(11.5),
                                    );
                                });
                            });
                        }
                    });
            }
        });
    });

    action
}

fn kpi_card(
    ui: &mut egui::Ui,
    title: &str,
    value: &str,
    subtitle: &str,
    accent: Color32,
    active: bool,
) {
    glass_card(ui, active.then_some(accent), |ui| {
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 3.0;
            ui.label(
                RichText::new(title)
                    .color(colors::TEXT_MUTED)
                    .strong()
                    .size(10.5),
            );
            ui.label(RichText::new(value).color(accent).strong().size(18.0));
            ui.label(RichText::new(subtitle).color(colors::TEXT_MUTED).size(11.0));
        });
    });
}

fn paint_throughput_chart(ui: &mut egui::Ui, history: &[(f32, f32)], height: f32) {
    let width = ui.available_width().max(180.0);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, height), egui::Sense::hover());
    let p = ui.painter();

    p.rect(
        rect,
        CornerRadius::same(9),
        colors::GLASS_SUBPANEL,
        Stroke::new(1.0_f32, colors::BORDER),
        egui::StrokeKind::Inside,
    );

    let pad_l = 52.0_f32;
    let pad_r = 12.0_f32;
    let pad_t = 12.0_f32;
    let pad_b = 14.0_f32;
    let plot = Rect::from_min_max(
        Pos2::new(rect.left() + pad_l, rect.top() + pad_t),
        Pos2::new(rect.right() - pad_r, rect.bottom() - pad_b),
    );
    if plot.width() <= 10.0 || plot.height() <= 10.0 {
        return;
    }

    let max_val = history
        .iter()
        .map(|(u, d)| u.max(*d))
        .fold(1.0_f32, f32::max)
        * 1.15;

    let grid_color = Color32::from_rgba_unmultiplied(255, 255, 255, 16);
    for step in 0..=2 {
        let frac = step as f32 / 2.0;
        let y = plot.bottom() - frac * plot.height();
        p.line_segment(
            [Pos2::new(plot.left(), y), Pos2::new(plot.right(), y)],
            Stroke::new(1.0_f32, grid_color),
        );
        let label = format!("{:.1}", max_val * frac);
        p.text(
            Pos2::new(plot.left() - 6.0, y),
            egui::Align2::RIGHT_CENTER,
            label,
            egui::FontId::monospace(10.0),
            colors::TEXT_MUTED,
        );
    }

    if history.len() < 2 {
        return;
    }

    let n = history.len();
    let dx = plot.width() / (n - 1) as f32;

    let mut down_pts = Vec::with_capacity(n);
    let mut up_pts = Vec::with_capacity(n);
    for (i, (up, down)) in history.iter().enumerate() {
        let x = plot.left() + i as f32 * dx;
        let yd = plot.bottom() - ((*down / max_val).clamp(0.0, 1.0) * plot.height());
        let yu = plot.bottom() - ((*up / max_val).clamp(0.0, 1.0) * plot.height());
        down_pts.push(Pos2::new(x, yd));
        up_pts.push(Pos2::new(x, yu));
    }

    let down_fill = Color32::from_rgba_unmultiplied(96, 165, 250, 28);
    let up_fill = Color32::from_rgba_unmultiplied(52, 211, 153, 28);
    for i in 0..(n - 1) {
        let d0 = down_pts[i];
        let d1 = down_pts[i + 1];
        if d0.y < plot.bottom() - 0.5 || d1.y < plot.bottom() - 0.5 {
            p.add(egui::Shape::convex_polygon(
                vec![
                    d0,
                    d1,
                    Pos2::new(d1.x, plot.bottom()),
                    Pos2::new(d0.x, plot.bottom()),
                ],
                down_fill,
                Stroke::NONE,
            ));
        }
        let u0 = up_pts[i];
        let u1 = up_pts[i + 1];
        if u0.y < plot.bottom() - 0.5 || u1.y < plot.bottom() - 0.5 {
            p.add(egui::Shape::convex_polygon(
                vec![
                    u0,
                    u1,
                    Pos2::new(u1.x, plot.bottom()),
                    Pos2::new(u0.x, plot.bottom()),
                ],
                up_fill,
                Stroke::NONE,
            ));
        }
    }

    p.add(egui::Shape::line(
        down_pts,
        Stroke::new(2.0_f32, colors::ACCENT_CYAN),
    ));
    p.add(egui::Shape::line(
        up_pts,
        Stroke::new(2.0_f32, colors::STATUS_ON),
    ));
}

fn fmt_bytes(bytes: u64) -> String {
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const KB: f64 = 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}
