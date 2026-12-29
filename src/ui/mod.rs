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

use egui::epaint::{Mesh, Shadow, Vertex};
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

    // Deep midnight aurora base & frosted glass layers
    pub const BG_BASE: Color32 = Color32::from_rgb(7, 12, 26);
    pub const BG_PANEL: Color32 = rgba(12, 19, 38, 198);
    pub const BG_CARD: Color32 = rgba(18, 28, 52, 168);

    pub const GLASS_TOPBAR: Color32 = rgba(13, 21, 42, 185);
    pub const GLASS_SIDEBAR: Color32 = rgba(11, 18, 36, 172);
    pub const GLASS_STATUSBAR: Color32 = rgba(10, 16, 32, 200);
    pub const GLASS_CARD: Color32 = rgba(22, 34, 64, 152);
    pub const GLASS_CARD_ACTIVE: Color32 = rgba(18, 42, 66, 166);
    pub const GLASS_SUBPANEL: Color32 = rgba(9, 15, 31, 176);
    pub const GLASS_WINDOW: Color32 = rgba(15, 24, 46, 236);
    pub const GLASS_INPUT: Color32 = rgba(8, 13, 28, 210);

    // Specular glass borders & highlights
    pub const BORDER: Color32 = rgba(255, 255, 255, 30);
    pub const BORDER_STRONG: Color32 = rgba(186, 230, 253, 58);
    pub const SPECULAR_TOP: Color32 = rgba(255, 255, 255, 62);
    pub const DIVIDER: Color32 = rgba(255, 255, 255, 20);

    // Typography hierarchy
    pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(241, 245, 249);
    pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(203, 213, 225);
    pub const TEXT_MUTED: Color32 = Color32::from_rgb(148, 163, 184);

    // Luminous modern accents
    pub const ACCENT_CYAN: Color32 = Color32::from_rgb(56, 189, 248);
    pub const ACCENT_INDIGO: Color32 = Color32::from_rgb(129, 140, 248);
    pub const ACCENT_TEAL: Color32 = Color32::from_rgb(45, 212, 191);
    pub const STATUS_ON: Color32 = Color32::from_rgb(52, 211, 153);
    pub const STATUS_OFF: Color32 = Color32::from_rgb(100, 116, 139);
    pub const STATUS_WARN: Color32 = Color32::from_rgb(251, 191, 36);
    pub const STATUS_ERR: Color32 = Color32::from_rgb(248, 113, 113);
    pub const STATUS_AUTH: Color32 = Color32::from_rgb(192, 132, 252);
}

pub fn apply_dark_theme(ctx: &egui::Context) {
    let mut visuals = Visuals::dark();
    visuals.panel_fill = Color32::TRANSPARENT;
    visuals.window_fill = colors::GLASS_WINDOW;
    visuals.extreme_bg_color = colors::GLASS_INPUT;
    visuals.faint_bg_color = Color32::from_rgba_unmultiplied(255, 255, 255, 10);

    visuals.widgets.noninteractive.bg_fill = colors::GLASS_CARD;
    visuals.widgets.noninteractive.weak_bg_fill = Color32::from_rgba_unmultiplied(255, 255, 255, 10);
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, colors::BORDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, colors::TEXT_PRIMARY);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(10);

    visuals.widgets.inactive.bg_fill = Color32::from_rgba_unmultiplied(255, 255, 255, 16);
    visuals.widgets.inactive.weak_bg_fill = Color32::from_rgba_unmultiplied(255, 255, 255, 14);
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 32));
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, colors::TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(9);

    visuals.widgets.hovered.bg_fill = Color32::from_rgba_unmultiplied(56, 189, 248, 36);
    visuals.widgets.hovered.weak_bg_fill = Color32::from_rgba_unmultiplied(56, 189, 248, 28);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(125, 211, 252, 130));
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(9);

    visuals.widgets.active.bg_fill = Color32::from_rgba_unmultiplied(14, 165, 233, 90);
    visuals.widgets.active.weak_bg_fill = Color32::from_rgba_unmultiplied(14, 165, 233, 75);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, colors::ACCENT_CYAN);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.widgets.active.corner_radius = CornerRadius::same(9);

    visuals.widgets.open.bg_fill = Color32::from_rgba_unmultiplied(30, 48, 86, 220);
    visuals.widgets.open.weak_bg_fill = Color32::from_rgba_unmultiplied(30, 48, 86, 210);
    visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, colors::BORDER_STRONG);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.widgets.open.corner_radius = CornerRadius::same(9);

    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(56, 189, 248, 65);
    visuals.selection.stroke = Stroke::new(1.0_f32, colors::ACCENT_CYAN);

    visuals.window_corner_radius = CornerRadius::same(16);
    visuals.window_stroke = Stroke::new(1.0_f32, colors::BORDER_STRONG);
    visuals.window_shadow = Shadow {
        offset: [0, 12],
        blur: 32,
        spread: 0,
        color: Color32::from_rgba_unmultiplied(2, 6, 20, 175),
    };
    visuals.popup_shadow = Shadow {
        offset: [0, 8],
        blur: 20,
        spread: 0,
        color: Color32::from_rgba_unmultiplied(2, 6, 20, 160),
    };
    visuals.menu_corner_radius = CornerRadius::same(12);

    let mut style: Style = (*ctx.style()).clone();
    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(9.0, 9.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.window_margin = Margin::same(16);
    style.spacing.combo_height = 240.0;
    ctx.set_style(style);
}

/// Paints a smooth, atmospheric midnight aurora gradient + soft radial light blooms
/// on the background layer so translucent glass panels & cards visibly frost over light.
pub fn paint_aurora_backdrop(ctx: &egui::Context) {
    let rect = ctx.screen_rect();
    let painter = ctx.layer_painter(egui::LayerId::background());

    // 1. Four-corner smooth gradient base mesh
    let mut mesh = Mesh::default();
    let uv = Pos2::ZERO;
    mesh.vertices.push(Vertex {
        pos: rect.left_top(),
        uv,
        color: Color32::from_rgb(7, 15, 34),
    });
    mesh.vertices.push(Vertex {
        pos: rect.right_top(),
        uv,
        color: Color32::from_rgb(17, 14, 44),
    });
    mesh.vertices.push(Vertex {
        pos: rect.right_bottom(),
        uv,
        color: Color32::from_rgb(10, 13, 30),
    });
    mesh.vertices.push(Vertex {
        pos: rect.left_bottom(),
        uv,
        color: Color32::from_rgb(6, 18, 34),
    });
    mesh.indices.extend_from_slice(&[0, 1, 2, 0, 2, 3]);
    painter.add(egui::Shape::mesh(mesh));

    // 2. Layered soft radial aurora orbs (concentric rings with smooth falloff)
    let w = rect.width().max(320.0);
    let h = rect.height().max(240.0);
    paint_radial_orb(
        &painter,
        Pos2::new(rect.left() + w * 0.14, rect.top() + h * 0.12),
        w.min(h) * 0.62,
        (14, 165, 233),
        38.0,
    );
    paint_radial_orb(
        &painter,
        Pos2::new(rect.left() + w * 0.86, rect.top() + h * 0.16),
        w.min(h) * 0.58,
        (99, 102, 241),
        36.0,
    );
    paint_radial_orb(
        &painter,
        Pos2::new(rect.left() + w * 0.64, rect.top() + h * 0.82),
        w.min(h) * 0.54,
        (20, 184, 166),
        28.0,
    );
    paint_radial_orb(
        &painter,
        Pos2::new(rect.left() + w * 0.12, rect.top() + h * 0.88),
        w.min(h) * 0.45,
        (168, 85, 247),
        24.0,
    );

    // 3. Subtle architectural micro-dot texture for tactile frosted-glass depth
    let dot_color = Color32::from_rgba_unmultiplied(226, 232, 240, 8);
    let step = 32.0_f32;
    let mut y = rect.top() + 16.0;
    while y < rect.bottom() {
        let mut x = rect.left() + 16.0;
        while x < rect.right() {
            painter.circle_filled(Pos2::new(x, y), 1.0_f32, dot_color);
            x += step;
        }
        y += step;
    }
}

fn paint_radial_orb(
    painter: &egui::Painter,
    center: Pos2,
    radius: f32,
    rgb: (u8, u8, u8),
    peak_alpha: f32,
) {
    let steps = 14usize;
    for i in (1..=steps).rev() {
        let t = i as f32 / steps as f32; // 1.0 (outer) -> ~0.07 (inner)
        let r = radius * t;
        let falloff = (1.0 - t).powf(1.85);
        let alpha = ((peak_alpha * falloff) / (steps as f32 * 0.24)).clamp(1.0, 28.0) as u8;
        painter.circle_filled(
            center,
            r,
            Color32::from_rgba_unmultiplied(rgb.0, rgb.1, rgb.2, alpha),
        );
    }
}

/// Renders a modern frosted-glass card with subtle drop shadow, luminous hairline border,
/// top specular glass sheen, and optional left-edge status accent bar.
pub fn glass_card<R>(
    ui: &mut egui::Ui,
    accent: Option<Color32>,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    let (fill, border_color) = match accent {
        Some(c) => (
            colors::GLASS_CARD_ACTIVE,
            Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), 110),
        ),
        None => (colors::GLASS_CARD, colors::BORDER),
    };

    let resp = egui::Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, border_color))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::same(16))
        .shadow(Shadow {
            offset: [0, 8],
            blur: 22,
            spread: 0,
            color: Color32::from_rgba_unmultiplied(2, 6, 20, 95),
        })
        .show(ui, add_contents);

    let rect = resp.response.rect;
    let painter = ui.painter();

    // Top-edge specular glass reflection line
    let top_inset = 14.0_f32;
    if rect.width() > top_inset * 2.0 + 4.0 {
        let sheen = match accent {
            Some(c) => Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), 95),
            None => colors::SPECULAR_TOP,
        };
        painter.line_segment(
            [
                Pos2::new(rect.left() + top_inset, rect.top() + 1.0),
                Pos2::new(rect.right() - top_inset, rect.top() + 1.0),
            ],
            Stroke::new(1.0_f32, sheen),
        );
    }

    // Optional glowing left status accent pill
    if let Some(c) = accent {
        let bar_rect = Rect::from_min_max(
            Pos2::new(rect.left() + 2.0, rect.top() + 14.0),
            Pos2::new(rect.left() + 5.0, (rect.bottom() - 14.0).max(rect.top() + 18.0)),
        );
        painter.rect_filled(bar_rect, CornerRadius::same(2), c);
    }

    resp
}

/// Renders a recessed darker frosted inner panel (for URL pills, firewall items, log viewer).
pub fn glass_subpanel<R>(
    ui: &mut egui::Ui,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    egui::Frame::new()
        .fill(colors::GLASS_SUBPANEL)
        .stroke(Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 22)))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(12, 9))
        .show(ui, add_contents)
}

/// Frosted pill badge with subtle tinted glass fill and crisp luminous outline.
pub fn pill_badge(ui: &mut egui::Ui, text: &str, bg: Color32, fg: Color32) {
    let tint_bg = Color32::from_rgba_unmultiplied(bg.r(), bg.g(), bg.b(), 155);
    let border = Color32::from_rgba_unmultiplied(fg.r(), fg.g(), fg.b(), 90);
    egui::Frame::new()
        .fill(tint_bg)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(CornerRadius::same(99))
        .inner_margin(Margin::symmetric(9, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(fg).strong().size(11.0));
        });
}

/// Accent-tinted glass button (used for primary Start, Stop, + Baru, Firewall actions).
pub fn glass_accent_button<'a>(text: &str, accent: Color32) -> egui::Button<'a> {
    egui::Button::new(RichText::new(text).color(accent).strong())
        .fill(Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 34))
        .stroke(Stroke::new(
            1.0_f32,
            Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 125),
        ))
        .corner_radius(CornerRadius::same(9))
}

/// Compact frosted glass small button with optional accent tint.
pub fn glass_small_button<'a>(text: &str, accent: Option<Color32>) -> egui::Button<'a> {
    match accent {
        Some(c) => egui::Button::new(RichText::new(text).color(c).strong().size(12.0))
            .fill(Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), 28))
            .stroke(Stroke::new(
                1.0_f32,
                Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), 105),
            ))
            .corner_radius(CornerRadius::same(8))
            .small(),
        None => egui::Button::new(RichText::new(text).color(colors::TEXT_SECONDARY).size(12.0))
            .fill(Color32::from_rgba_unmultiplied(255, 255, 255, 16))
            .stroke(Stroke::new(
                1.0_f32,
                Color32::from_rgba_unmultiplied(255, 255, 255, 32),
            ))
            .corner_radius(CornerRadius::same(8))
            .small(),
    }
}

/// Paints a crisp vector glowing status dot (no Unicode glyph dependency).
pub fn status_dot_glow(ui: &mut egui::Ui, color: Color32, glowing: bool) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
    let center = rect.center();
    let painter = ui.painter();
    if glowing {
        painter.circle_filled(
            center,
            5.8_f32,
            Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 52),
        );
    }
    painter.circle_filled(center, 3.4_f32, color);
}

/// Paints the ProtoDeck geometric glass emblem in the top header bar.
pub fn paint_brand_emblem(ui: &mut egui::Ui, size: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let p = ui.painter();
    let r = CornerRadius::same((size * 0.28) as u8);

    // Outer glow
    p.rect_filled(
        rect.expand(2.0),
        CornerRadius::same((size * 0.32) as u8),
        Color32::from_rgba_unmultiplied(56, 189, 248, 35),
    );
    // Frosted badge background
    p.rect_filled(rect, r, Color32::from_rgb(12, 34, 66));
    p.rect_stroke(
        rect,
        r,
        Stroke::new(1.2_f32, Color32::from_rgba_unmultiplied(125, 211, 252, 180)),
        egui::StrokeKind::Inside,
    );

    // Three sleek stacked protocol signal bars inside the emblem
    let cx = rect.center().x;
    let cy = rect.center().y;
    let w = size * 0.52;
    let bar_h = (size * 0.11).max(2.0);
    let bars = [
        (cy - size * 0.20, w, colors::ACCENT_CYAN),
        (cy, w * 0.78, colors::ACCENT_INDIGO),
        (cy + size * 0.20, w * 0.56, colors::ACCENT_TEAL),
    ];
    for (y, bw, col) in bars {
        let bar = Rect::from_min_size(
            Pos2::new(cx - w * 0.5, y - bar_h * 0.5),
            egui::vec2(bw, bar_h),
        );
        p.rect_filled(bar, CornerRadius::same(2), col);
    }
}

/// Modern page section heading with optional muted subtitle.
pub fn section_header(ui: &mut egui::Ui, title: &str, subtitle: Option<&str>) {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 2.0;
        ui.label(
            RichText::new(title)
                .color(colors::TEXT_PRIMARY)
                .strong()
                .size(20.0),
        );
        if let Some(sub) = subtitle {
            ui.label(RichText::new(sub).color(colors::TEXT_MUTED).size(12.0));
        }
    });
}

/// Compact frosted KPI stat chip for the top summary strip.
pub fn metric_glass_chip(ui: &mut egui::Ui, label: &str, value: &str, accent: Color32) {
    egui::Frame::new()
        .fill(Color32::from_rgba_unmultiplied(18, 28, 54, 155))
        .stroke(Stroke::new(
            1.0_f32,
            Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 72),
        ))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                ui.label(RichText::new(label).color(colors::TEXT_MUTED).size(10.5));
                ui.label(RichText::new(value).color(accent).strong().size(14.5));
            });
        });
}
