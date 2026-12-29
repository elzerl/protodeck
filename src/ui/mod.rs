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

use egui::epaint::Shadow;
use egui::{Color32, CornerRadius, Margin, Pos2, Rect, RichText, Stroke, Style, Visuals};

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

    const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Color32 {
        let pr = ((r as u16 * a as u16 + 127) / 255) as u8;
        let pg = ((g as u16 * a as u16 + 127) / 255) as u8;
        let pb = ((b as u16 * a as u16 + 127) / 255) as u8;
        Color32::from_rgba_premultiplied(pr, pg, pb, a)
    }

    // Minimalist monochrome obsidian canvas & frosted graphite glass surfaces
    pub const BG_BASE: Color32 = Color32::from_rgb(13, 16, 22);
    pub const BG_PANEL: Color32 = rgba(19, 23, 31, 236);
    pub const BG_CARD: Color32 = rgba(26, 31, 41, 206);

    pub const GLASS_TOPBAR: Color32 = rgba(19, 23, 31, 236);
    pub const GLASS_SIDEBAR: Color32 = rgba(16, 20, 27, 238);
    pub const GLASS_STATUSBAR: Color32 = rgba(15, 18, 25, 244);
    pub const GLASS_CARD: Color32 = rgba(26, 31, 41, 198);
    pub const GLASS_CARD_ACTIVE: Color32 = rgba(29, 36, 48, 214);
    pub const GLASS_SUBPANEL: Color32 = rgba(15, 19, 26, 218);
    pub const GLASS_WINDOW: Color32 = rgba(22, 26, 35, 246);
    pub const GLASS_INPUT: Color32 = rgba(12, 15, 21, 235);

    // Subtle specular glass hairlines (neutral monochrome white alpha)
    pub const BORDER: Color32 = rgba(255, 255, 255, 22);
    pub const BORDER_STRONG: Color32 = rgba(255, 255, 255, 42);
    pub const SPECULAR_TOP: Color32 = rgba(255, 255, 255, 46);
    pub const DIVIDER: Color32 = rgba(255, 255, 255, 16);

    // Crisp professional typography
    pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(238, 242, 247);
    pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(194, 203, 216);
    pub const TEXT_MUTED: Color32 = Color32::from_rgb(134, 146, 164);

    // Understated executive accents (single steel-blue primary + muted semantic states)
    pub const ACCENT_CYAN: Color32 = Color32::from_rgb(96, 165, 250); // Executive steel blue
    pub const ACCENT_INDIGO: Color32 = Color32::from_rgb(148, 163, 184); // Neutral cool slate
    pub const ACCENT_TEAL: Color32 = Color32::from_rgb(100, 181, 196); // Muted slate-teal
    pub const STATUS_ON: Color32 = Color32::from_rgb(52, 211, 153);
    pub const STATUS_OFF: Color32 = Color32::from_rgb(100, 116, 139);
    pub const STATUS_WARN: Color32 = Color32::from_rgb(245, 158, 11);
    pub const STATUS_ERR: Color32 = Color32::from_rgb(239, 68, 68);
    pub const STATUS_AUTH: Color32 = Color32::from_rgb(147, 197, 253);
}

pub fn apply_dark_theme(ctx: &egui::Context) {
    let mut visuals = Visuals::dark();
    visuals.panel_fill = colors::BG_BASE;
    visuals.window_fill = colors::GLASS_WINDOW;
    visuals.extreme_bg_color = colors::GLASS_INPUT;
    visuals.faint_bg_color = Color32::from_rgba_unmultiplied(255, 255, 255, 8);

    visuals.widgets.noninteractive.bg_fill = colors::GLASS_CARD;
    visuals.widgets.noninteractive.weak_bg_fill = Color32::from_rgba_unmultiplied(255, 255, 255, 8);
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, colors::BORDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, colors::TEXT_PRIMARY);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(10);

    visuals.widgets.inactive.bg_fill = Color32::from_rgba_unmultiplied(255, 255, 255, 13);
    visuals.widgets.inactive.weak_bg_fill = Color32::from_rgba_unmultiplied(255, 255, 255, 11);
    visuals.widgets.inactive.bg_stroke =
        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 26));
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, colors::TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(8);

    visuals.widgets.hovered.bg_fill = Color32::from_rgba_unmultiplied(255, 255, 255, 24);
    visuals.widgets.hovered.weak_bg_fill = Color32::from_rgba_unmultiplied(255, 255, 255, 20);
    visuals.widgets.hovered.bg_stroke =
        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 56));
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(8);

    visuals.widgets.active.bg_fill = Color32::from_rgba_unmultiplied(96, 165, 250, 58);
    visuals.widgets.active.weak_bg_fill = Color32::from_rgba_unmultiplied(96, 165, 250, 48);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, colors::ACCENT_CYAN);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.widgets.active.corner_radius = CornerRadius::same(8);

    visuals.widgets.open.bg_fill = Color32::from_rgba_unmultiplied(30, 36, 48, 240);
    visuals.widgets.open.weak_bg_fill = Color32::from_rgba_unmultiplied(30, 36, 48, 232);
    visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, colors::BORDER_STRONG);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.widgets.open.corner_radius = CornerRadius::same(8);

    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(96, 165, 250, 52);
    visuals.selection.stroke = Stroke::new(1.0_f32, colors::ACCENT_CYAN);

    visuals.window_corner_radius = CornerRadius::same(14);
    visuals.window_stroke = Stroke::new(1.0_f32, colors::BORDER_STRONG);
    visuals.window_shadow = Shadow {
        offset: [0, 12],
        blur: 28,
        spread: 0,
        color: Color32::from_rgba_unmultiplied(0, 0, 0, 145),
    };
    visuals.popup_shadow = Shadow {
        offset: [0, 8],
        blur: 18,
        spread: 0,
        color: Color32::from_rgba_unmultiplied(0, 0, 0, 130),
    };
    visuals.menu_corner_radius = CornerRadius::same(10);

    let mut style: Style = (*ctx.style()).clone();
    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(11.0, 5.5);
    style.spacing.window_margin = Margin::same(16);
    style.spacing.combo_height = 240.0;
    ctx.set_style(style);
}

/// Paints a clean, solid professional dark charcoal canvas (no colorful blobs or patterns).
pub fn paint_aurora_backdrop(ctx: &egui::Context) {
    let rect = ctx.screen_rect();
    let painter = ctx.layer_painter(egui::LayerId::background());
    painter.rect_filled(rect, CornerRadius::ZERO, colors::BG_BASE);
}

/// Renders a clean, understated frosted-glass card with subtle drop shadow, crisp hairline border,
/// and subtle top specular glass sheen.
pub fn glass_card<R>(
    ui: &mut egui::Ui,
    accent: Option<Color32>,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    let (fill, border_color) = match accent {
        Some(c) => (
            colors::GLASS_CARD_ACTIVE,
            Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), 72),
        ),
        None => (colors::GLASS_CARD, colors::BORDER),
    };

    let resp = egui::Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, border_color))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(15))
        .shadow(Shadow {
            offset: [0, 6],
            blur: 18,
            spread: 0,
            color: Color32::from_rgba_unmultiplied(0, 0, 0, 75),
        })
        .show(ui, add_contents);

    let rect = resp.response.rect;
    let painter = ui.painter();

    // Crisp monochrome top specular edge line
    let top_inset = 12.0_f32;
    if rect.width() > top_inset * 2.0 + 4.0 {
        painter.line_segment(
            [
                Pos2::new(rect.left() + top_inset, rect.top() + 1.0),
                Pos2::new(rect.right() - top_inset, rect.top() + 1.0),
            ],
            Stroke::new(1.0_f32, colors::SPECULAR_TOP),
        );
    }

    // Subtle thin left status indicator bar when active/alerted
    if let Some(c) = accent {
        let bar_rect = Rect::from_min_max(
            Pos2::new(rect.left() + 2.0, rect.top() + 14.0),
            Pos2::new(
                rect.left() + 4.5,
                (rect.bottom() - 14.0).max(rect.top() + 18.0),
            ),
        );
        painter.rect_filled(bar_rect, CornerRadius::same(2), c);
    }

    resp
}

/// Renders a recessed darker glass inner container (for URL pills, firewall items, log viewer).
pub fn glass_subpanel<R>(
    ui: &mut egui::Ui,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    egui::Frame::new()
        .fill(colors::GLASS_SUBPANEL)
        .stroke(Stroke::new(
            1.0_f32,
            Color32::from_rgba_unmultiplied(255, 255, 255, 18),
        ))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(12, 8))
        .show(ui, add_contents)
}

/// Clean frosted pill badge with subtle tinted fill and crisp hairline outline.
pub fn pill_badge(ui: &mut egui::Ui, text: &str, bg: Color32, fg: Color32) {
    let tint_bg = Color32::from_rgba_unmultiplied(bg.r(), bg.g(), bg.b(), 120);
    let border = Color32::from_rgba_unmultiplied(fg.r(), fg.g(), fg.b(), 72);
    egui::Frame::new()
        .fill(tint_bg)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(CornerRadius::same(99))
        .inner_margin(Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(fg).strong().size(11.0));
        });
}

/// Crisp rectangular version tag (not rounded pill) for neat, professional alignment.
pub fn version_tag(ui: &mut egui::Ui, text: &str) {
    egui::Frame::new()
        .fill(Color32::from_rgba_unmultiplied(255, 255, 255, 10))
        .stroke(Stroke::new(1.0_f32, colors::BORDER))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(
                RichText::new(text)
                    .monospace()
                    .color(colors::TEXT_MUTED)
                    .size(11.0),
            );
        });
}

/// Accent-tinted glass button (used for primary Start, Stop, + Baru, Firewall actions).
pub fn glass_accent_button<'a>(text: &str, accent: Color32) -> egui::Button<'a> {
    egui::Button::new(RichText::new(text).color(accent).strong())
        .fill(Color32::from_rgba_unmultiplied(
            accent.r(),
            accent.g(),
            accent.b(),
            26,
        ))
        .stroke(Stroke::new(
            1.0_f32,
            Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 95),
        ))
        .corner_radius(CornerRadius::same(8))
}

/// Compact frosted glass small button with optional accent tint.
pub fn glass_small_button<'a>(text: &str, accent: Option<Color32>) -> egui::Button<'a> {
    match accent {
        Some(c) => egui::Button::new(RichText::new(text).color(c).strong().size(12.0))
            .fill(Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), 22))
            .stroke(Stroke::new(
                1.0_f32,
                Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), 82),
            ))
            .corner_radius(CornerRadius::same(7))
            .small(),
        None => egui::Button::new(RichText::new(text).color(colors::TEXT_SECONDARY).size(12.0))
            .fill(Color32::from_rgba_unmultiplied(255, 255, 255, 12))
            .stroke(Stroke::new(
                1.0_f32,
                Color32::from_rgba_unmultiplied(255, 255, 255, 24),
            ))
            .corner_radius(CornerRadius::same(7))
            .small(),
    }
}

/// Paints a crisp vector status dot (clean & sharp, zero Unicode font issues).
pub fn status_dot_glow(ui: &mut egui::Ui, color: Color32, active: bool) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
    let center = rect.center();
    let painter = ui.painter();
    if active {
        painter.circle_filled(
            center,
            5.2_f32,
            Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 38),
        );
    }
    painter.circle_filled(center, 3.2_f32, color);
}

/// Paints the minimalist monochrome-glass ProtoDeck brand emblem.
pub fn paint_brand_emblem(ui: &mut egui::Ui, size: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let p = ui.painter();
    let r = CornerRadius::same((size * 0.26) as u8);

    p.rect_filled(rect, r, Color32::from_rgb(24, 30, 42));
    p.rect_stroke(
        rect,
        r,
        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 58)),
        egui::StrokeKind::Inside,
    );

    let cx = rect.center().x;
    let cy = rect.center().y;
    let w = size * 0.52;
    let bar_h = (size * 0.11).max(2.0);
    let bars = [
        (cy - size * 0.20, w, colors::ACCENT_CYAN),
        (cy, w * 0.78, colors::TEXT_SECONDARY),
        (cy + size * 0.20, w * 0.56, colors::TEXT_MUTED),
    ];
    for (y, bw, col) in bars {
        let bar = Rect::from_min_size(
            Pos2::new(cx - w * 0.5, y - bar_h * 0.5),
            egui::vec2(bw, bar_h),
        );
        p.rect_filled(bar, CornerRadius::same(2), col);
    }
}

/// Clean modern page section heading with optional muted subtitle.
pub fn section_header(ui: &mut egui::Ui, title: &str, subtitle: Option<&str>) {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 2.0;
        ui.label(
            RichText::new(title)
                .color(colors::TEXT_PRIMARY)
                .strong()
                .size(19.0),
        );
        if let Some(sub) = subtitle {
            ui.label(RichText::new(sub).color(colors::TEXT_MUTED).size(12.0));
        }
    });
}

/// Compact frosted KPI stat chip for the top summary strip.
pub fn metric_glass_chip(ui: &mut egui::Ui, label: &str, value: &str, accent: Color32) {
    egui::Frame::new()
        .fill(colors::GLASS_CARD)
        .stroke(Stroke::new(1.0_f32, colors::BORDER))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(12, 7))
        .show(ui, |ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                ui.label(RichText::new(label).color(colors::TEXT_MUTED).size(10.0));
                ui.label(RichText::new(value).color(accent).strong().size(14.0));
            });
        });
}
