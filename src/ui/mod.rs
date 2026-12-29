pub mod icon;
pub mod logs_view;
pub mod monitor_view;
pub mod network_view;
pub mod profiles_view;
pub mod security_view;
pub mod settings_view;
pub mod sidebar;
pub mod tray;
pub mod users_view;

use egui::{Color32, CornerRadius, Stroke, Style, Visuals};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Profiles,
    LiveMonitor,
    UsersAndFolders,
    FirewallAndNet,
    SecurityIp,
    ActivityLogs,
    Settings,
}

pub mod colors {
    use egui::Color32;

    pub const BG_BASE: Color32 = Color32::from_rgb(15, 23, 42);
    pub const BG_PANEL: Color32 = Color32::from_rgb(20, 29, 49);
    pub const BG_CARD: Color32 = Color32::from_rgb(30, 41, 59);
    pub const BORDER: Color32 = Color32::from_rgb(51, 65, 85);
    pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(226, 232, 240);
    pub const TEXT_MUTED: Color32 = Color32::from_rgb(148, 163, 184);
    pub const ACCENT_CYAN: Color32 = Color32::from_rgb(56, 189, 248);
    pub const STATUS_ON: Color32 = Color32::from_rgb(34, 197, 94);
    pub const STATUS_OFF: Color32 = Color32::from_rgb(100, 116, 139);
    pub const STATUS_WARN: Color32 = Color32::from_rgb(245, 158, 11);
    pub const STATUS_ERR: Color32 = Color32::from_rgb(239, 68, 68);
    pub const STATUS_AUTH: Color32 = Color32::from_rgb(168, 85, 247);
}

pub fn apply_dark_theme(ctx: &egui::Context) {
    let mut visuals = Visuals::dark();
    visuals.panel_fill = colors::BG_BASE;
    visuals.window_fill = colors::BG_PANEL;
    visuals.extreme_bg_color = Color32::from_rgb(11, 17, 32);
    visuals.faint_bg_color = colors::BG_CARD;
    visuals.widgets.noninteractive.bg_fill = colors::BG_CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, colors::BORDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, colors::TEXT_PRIMARY);
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(36, 49, 71);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(6);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(47, 65, 94);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(6);
    visuals.widgets.active.bg_fill = Color32::from_rgb(2, 132, 199);
    visuals.widgets.active.corner_radius = CornerRadius::same(6);
    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(56, 189, 248, 60);
    visuals.selection.stroke = Stroke::new(1.0_f32, colors::ACCENT_CYAN);
    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.window_stroke = Stroke::new(1.0_f32, colors::BORDER);

    let mut style: Style = (*ctx.style()).clone();
    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    ctx.set_style(style);
}

pub fn pill_badge(ui: &mut egui::Ui, text: &str, bg: Color32, fg: Color32) {
    egui::Frame::new()
        .fill(bg)
        .corner_radius(CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).color(fg).strong().size(11.5));
        });
}
