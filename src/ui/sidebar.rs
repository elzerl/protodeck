use egui::{Color32, CornerRadius, Margin, Pos2, Rect, RichText, Stroke};
use std::collections::HashMap;

use crate::config::models::ServerProfile;
use crate::core::manager::ProfileRunState;
use crate::ui::{colors, glass_accent_button, status_dot_glow, ActiveTab};

/// Renders the left navigation rail + engine status list + bottom Exit App action.
/// Returns `true` if the user clicked the explicit "Exit App" button.
pub fn render_sidebar(
    ui: &mut egui::Ui,
    active_tab: &mut ActiveTab,
    profiles: &[ServerProfile],
    statuses: &HashMap<String, ProfileRunState>,
    active_sessions_count: usize,
    banned_count: usize,
    minimize_to_tray: bool,
) -> bool {
    let mut exit_clicked = false;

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
            colors::ACCENT_CYAN,
        ),
        (
            ActiveTab::FirewallAndNet,
            "Firewall & Net",
            None,
            colors::ACCENT_CYAN,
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
            colors::ACCENT_CYAN,
        ),
        (ActiveTab::Settings, "Settings", None, colors::ACCENT_CYAN),
    ];

    for (tab, label, count_badge, badge_accent) in nav_items {
        let selected = *active_tab == tab;
        let width = ui.available_width();
        let height = 33.0_f32;
        let (rect, response) =
            ui.allocate_exact_size(egui::vec2(width, height), egui::Sense::click());

        let hovered = response.hovered();
        let bg = if selected {
            Color32::from_rgba_unmultiplied(255, 255, 255, 18)
        } else if hovered {
            Color32::from_rgba_unmultiplied(255, 255, 255, 10)
        } else {
            Color32::TRANSPARENT
        };
        let stroke = if selected {
            Stroke::new(1.0_f32, colors::BORDER_STRONG)
        } else if hovered {
            Stroke::new(1.0_f32, colors::BORDER)
        } else {
            Stroke::NONE
        };

        let painter = ui.painter();
        painter.rect(
            rect,
            CornerRadius::same(9),
            bg,
            stroke,
            egui::StrokeKind::Inside,
        );

        // Minimalist steel-blue active rail bar
        if selected {
            let pill = Rect::from_min_max(
                Pos2::new(rect.left() + 3.0, rect.top() + 7.0),
                Pos2::new(rect.left() + 5.5, rect.bottom() - 7.0),
            );
            painter.rect_filled(pill, CornerRadius::same(2), colors::ACCENT_CYAN);
        }

        let text_color = if selected || hovered {
            colors::TEXT_PRIMARY
        } else {
            colors::TEXT_SECONDARY
        };
        painter.text(
            Pos2::new(rect.left() + 14.0, rect.center().y),
            egui::Align2::LEFT_CENTER,
            label,
            egui::FontId::proportional(13.0),
            text_color,
        );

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
                Color32::from_rgba_unmultiplied(
                    badge_accent.r(),
                    badge_accent.g(),
                    badge_accent.b(),
                    28,
                ),
                Stroke::new(
                    1.0_f32,
                    Color32::from_rgba_unmultiplied(
                        badge_accent.r(),
                        badge_accent.g(),
                        badge_accent.b(),
                        80,
                    ),
                ),
                egui::StrokeKind::Inside,
            );
            painter.text(
                badge_rect.center(),
                egui::Align2::CENTER_CENTER,
                badge_txt,
                egui::FontId::proportional(11.0),
                badge_accent,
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

    // Reserve footer height for the Exit App button so the engine list scrolls cleanly above it
    let footer_h = 64.0_f32;
    let list_h = (ui.available_height() - footer_h).max(60.0);

    egui::ScrollArea::vertical()
        .max_height(list_h)
        .show(ui, |ui| {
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
                let (dot_color, active, state_tag) = match &state {
                    ProfileRunState::Running => (colors::STATUS_ON, true, "LIVE"),
                    ProfileRunState::Starting => (colors::STATUS_WARN, true, "INIT"),
                    ProfileRunState::Error(_) => (colors::STATUS_ERR, true, "ERR"),
                    ProfileRunState::Stopped => (colors::STATUS_OFF, false, "OFF"),
                };
                egui::Frame::new()
                    .fill(Color32::from_rgba_unmultiplied(255, 255, 255, 9))
                    .stroke(Stroke::new(1.0_f32, colors::BORDER))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(9, 6))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            status_dot_glow(ui, dot_color, active);
                            ui.label(
                                RichText::new(format!(
                                    "{} :{}",
                                    profile.protocol.label(),
                                    profile.port
                                ))
                                .color(colors::TEXT_PRIMARY)
                                .size(12.0),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.label(
                                        RichText::new(state_tag)
                                            .color(dot_color)
                                            .strong()
                                            .size(10.0),
                                    );
                                },
                            );
                        });
                        if let ProfileRunState::Error(err) = &state {
                            ui.label(RichText::new(err).color(colors::STATUS_ERR).size(10.5));
                        }
                    });
                ui.add_space(4.0);
            }
        });

    // Bottom-anchored Exit App footer
    ui.with_layout(egui::Layout::bottom_up(egui::Align::Center), |ui| {
        if ui
            .add_sized(
                egui::vec2(ui.available_width(), 32.0),
                glass_accent_button("Exit App", colors::STATUS_ERR),
            )
            .on_hover_text("Hentikan semua server dan keluar penuh dari ProtoDeck")
            .clicked()
        {
            exit_clicked = true;
        }
        ui.add_space(4.0);
        if minimize_to_tray {
            ui.label(
                RichText::new("Tombol X = sembunyikan ke Tray")
                    .color(colors::TEXT_MUTED)
                    .size(10.5),
            );
        }
    });

    exit_clicked
}
