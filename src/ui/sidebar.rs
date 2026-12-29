use egui::{Color32, CornerRadius, Margin, Pos2, Rect, RichText, Stroke};
use std::collections::HashMap;

use crate::config::models::ServerProfile;
use crate::core::manager::ProfileRunState;
use crate::ui::{colors, status_dot_glow, ActiveTab};

pub fn render_sidebar(
    ui: &mut egui::Ui,
    active_tab: &mut ActiveTab,
    profiles: &[ServerProfile],
    statuses: &HashMap<String, ProfileRunState>,
    active_sessions_count: usize,
    banned_count: usize,
) {
    ui.add_space(6.0);
    ui.label(
        RichText::new("NAVIGASI")
            .color(colors::TEXT_MUTED)
            .strong()
            .size(10.5),
    );
    ui.add_space(4.0);

    let nav_items: [(ActiveTab, &str, Option<usize>, Color32); 7] = [
        (
            ActiveTab::Profiles,
            "Profiles",
            Some(profiles.len()),
            colors::ACCENT_CYAN,
        ),
        (
            ActiveTab::LiveMonitor,
            "Live Monitor",
            (active_sessions_count > 0).then_some(active_sessions_count),
            colors::STATUS_ON,
        ),
        (
            ActiveTab::UsersAndFolders,
            "Users & Folders",
            None,
            colors::ACCENT_INDIGO,
        ),
        (
            ActiveTab::FirewallAndNet,
            "Firewall & Net",
            None,
            colors::ACCENT_TEAL,
        ),
        (
            ActiveTab::SecurityIp,
            "Security / IP",
            (banned_count > 0).then_some(banned_count),
            colors::STATUS_ERR,
        ),
        (
            ActiveTab::ActivityLogs,
            "Activity Logs",
            None,
            colors::STATUS_AUTH,
        ),
        (ActiveTab::Settings, "Settings", None, colors::TEXT_SECONDARY),
    ];

    for (tab, label, count_badge, accent) in nav_items {
        let selected = *active_tab == tab;
        let width = ui.available_width();
        let height = 34.0_f32;
        let (rect, response) =
            ui.allocate_exact_size(egui::vec2(width, height), egui::Sense::click());

        let hovered = response.hovered();
        let bg = if selected {
            Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 36)
        } else if hovered {
            Color32::from_rgba_unmultiplied(255, 255, 255, 16)
        } else {
            Color32::TRANSPARENT
        };
        let stroke = if selected {
            Stroke::new(
                1.0_f32,
                Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 115),
            )
        } else if hovered {
            Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 24))
        } else {
            Stroke::NONE
        };

        let painter = ui.painter();
        painter.rect(rect, CornerRadius::same(10), bg, stroke, egui::StrokeKind::Inside);

        // Glowing vertical indicator pill on the left when selected
        if selected {
            let pill = Rect::from_min_max(
                Pos2::new(rect.left() + 3.0, rect.top() + 7.0),
                Pos2::new(rect.left() + 6.0, rect.bottom() - 7.0),
            );
            painter.rect_filled(pill, CornerRadius::same(2), accent);
        }

        // Small geometric dot accent
        let dot_color = if selected {
            accent
        } else if hovered {
            colors::TEXT_SECONDARY
        } else {
            Color32::from_rgba_unmultiplied(148, 163, 184, 110)
        };
        painter.circle_filled(
            Pos2::new(rect.left() + 17.0, rect.center().y),
            if selected { 3.2_f32 } else { 2.3_f32 },
            dot_color,
        );

        // Tab label
        let text_color = if selected {
            Color32::WHITE
        } else if hovered {
            colors::TEXT_PRIMARY
        } else {
            colors::TEXT_SECONDARY
        };
        painter.text(
            Pos2::new(rect.left() + 28.0, rect.center().y),
            egui::Align2::LEFT_CENTER,
            label,
            egui::FontId::proportional(13.0),
            text_color,
        );

        // Optional right-aligned glass count pill
        if let Some(cnt) = count_badge {
            let badge_txt = cnt.to_string();
            let badge_w = (badge_txt.len() as f32 * 7.5 + 14.0).max(24.0);
            let badge_rect = Rect::from_min_max(
                Pos2::new(rect.right() - badge_w - 8.0, rect.center().y - 9.0),
                Pos2::new(rect.right() - 8.0, rect.center().y + 9.0),
            );
            painter.rect(
                badge_rect,
                CornerRadius::same(9),
                Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 42),
                Stroke::new(
                    1.0_f32,
                    Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 105),
                ),
                egui::StrokeKind::Inside,
            );
            painter.text(
                badge_rect.center(),
                egui::Align2::CENTER_CENTER,
                badge_txt,
                egui::FontId::proportional(11.0),
                accent,
            );
        }

        if response.clicked() {
            *active_tab = tab;
        }
        ui.add_space(2.0);
    }

    ui.add_space(10.0);
    let sep_rect = ui.available_rect_before_wrap();
    ui.painter().line_segment(
        [
            Pos2::new(sep_rect.left() + 4.0, sep_rect.top()),
            Pos2::new(sep_rect.right() - 4.0, sep_rect.top()),
        ],
        Stroke::new(1.0_f32, colors::DIVIDER),
    );
    ui.add_space(10.0);

    ui.label(
        RichText::new("STATUS ENGINE")
            .color(colors::TEXT_MUTED)
            .strong()
            .size(10.5),
    );
    ui.add_space(6.0);

    egui::ScrollArea::vertical().show(ui, |ui| {
        if profiles.is_empty() {
            ui.label(
                RichText::new("Belum ada profil")
                    .color(colors::TEXT_MUTED)
                    .italics()
                    .size(12.0),
            );
        }
        for profile in profiles {
            let state = statuses
                .get(&profile.id)
                .cloned()
                .unwrap_or(ProfileRunState::Stopped);
            let (dot_color, glowing, state_tag) = match &state {
                ProfileRunState::Running => (colors::STATUS_ON, true, "LIVE"),
                ProfileRunState::Starting => (colors::STATUS_WARN, true, "INIT"),
                ProfileRunState::Error(_) => (colors::STATUS_ERR, true, "ERR"),
                ProfileRunState::Stopped => (colors::STATUS_OFF, false, "OFF"),
            };
            egui::Frame::new()
                .fill(if glowing {
                    Color32::from_rgba_unmultiplied(dot_color.r(), dot_color.g(), dot_color.b(), 20)
                } else {
                    Color32::from_rgba_unmultiplied(255, 255, 255, 8)
                })
                .stroke(Stroke::new(
                    1.0_f32,
                    if glowing {
                        Color32::from_rgba_unmultiplied(
                            dot_color.r(),
                            dot_color.g(),
                            dot_color.b(),
                            70,
                        )
                    } else {
                        Color32::from_rgba_unmultiplied(255, 255, 255, 16)
                    },
                ))
                .corner_radius(CornerRadius::same(9))
                .inner_margin(Margin::symmetric(9, 6))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        status_dot_glow(ui, dot_color, glowing);
                        ui.label(
                            RichText::new(format!("{} :{}", profile.protocol.label(), profile.port))
                                .color(colors::TEXT_PRIMARY)
                                .strong()
                                .size(12.0),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                RichText::new(state_tag)
                                    .color(dot_color)
                                    .strong()
                                    .size(10.0),
                            );
                        });
                    });
                    if let ProfileRunState::Error(err) = &state {
                        ui.label(
                            RichText::new(err)
                                .color(colors::STATUS_ERR)
                                .size(10.5),
                        );
                    }
                });
            ui.add_space(4.0);
        }
    });
}
