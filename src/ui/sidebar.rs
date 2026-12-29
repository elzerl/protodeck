use egui::{Color32, RichText};
use std::collections::HashMap;

use crate::config::models::ServerProfile;
use crate::core::manager::ProfileRunState;
use crate::ui::{colors, ActiveTab};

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
            .size(11.0),
    );
    ui.add_space(4.0);

    let nav_items = [
        (
            ActiveTab::Profiles,
            format!("Profiles ({})", profiles.len()),
        ),
        (
            ActiveTab::LiveMonitor,
            if active_sessions_count > 0 {
                format!("Live Monitor ({})", active_sessions_count)
            } else {
                "Live Monitor".to_string()
            },
        ),
        (ActiveTab::UsersAndFolders, "Users & Folders".to_string()),
        (ActiveTab::FirewallAndNet, "Firewall & Net".to_string()),
        (
            ActiveTab::SecurityIp,
            if banned_count > 0 {
                format!("Security / IP ({})", banned_count)
            } else {
                "Security / IP".to_string()
            },
        ),
        (ActiveTab::ActivityLogs, "Activity Logs".to_string()),
        (ActiveTab::Settings, "Settings".to_string()),
    ];

    for (tab, label) in nav_items {
        let selected = *active_tab == tab;
        let text = if selected {
            RichText::new(format!("> {}", label))
                .color(colors::ACCENT_CYAN)
                .strong()
        } else {
            RichText::new(format!("  {}", label)).color(colors::TEXT_PRIMARY)
        };
        let btn = egui::Button::new(text)
            .fill(if selected {
                Color32::from_rgba_unmultiplied(56, 189, 248, 28)
            } else {
                Color32::TRANSPARENT
            })
            .min_size(egui::vec2(ui.available_width(), 30.0));
        if ui.add(btn).clicked() {
            *active_tab = tab;
        }
    }

    ui.add_space(12.0);
    ui.separator();
    ui.add_space(8.0);
    ui.label(
        RichText::new("STATUS ENGINE")
            .color(colors::TEXT_MUTED)
            .strong()
            .size(11.0),
    );
    ui.add_space(4.0);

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
            let (dot, dot_color) = match &state {
                ProfileRunState::Running => ("●", colors::STATUS_ON),
                ProfileRunState::Starting => ("◐", colors::STATUS_WARN),
                ProfileRunState::Error(_) => ("●", colors::STATUS_ERR),
                ProfileRunState::Stopped => ("○", colors::STATUS_OFF),
            };
            ui.horizontal(|ui| {
                ui.label(RichText::new(dot).color(dot_color).strong());
                ui.label(
                    RichText::new(format!("{} :{}", profile.protocol.label(), profile.port))
                        .color(colors::TEXT_PRIMARY)
                        .size(12.5),
                );
            });
            if let ProfileRunState::Error(err) = &state {
                ui.label(
                    RichText::new(err)
                        .color(colors::STATUS_ERR)
                        .size(10.5),
                );
            }
        }
    });
}
