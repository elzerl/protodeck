//! Procedural anti-aliased ProtoDeck emblem shared by the window icon, System Tray, and tests.

/// Render a crisp `size x size` RGBA8 ProtoDeck icon (unmultiplied alpha).
/// Matches `assets/protodeck.ico`: rounded dark-navy badge (#0F172A), cyan border (#38BDF8),
/// stylized geometric "P", and three protocol status dots (WebDAV cyan, SFTP green, FTP violet).
pub fn render_app_icon_rgba(size: u32) -> Vec<u8> {
    let mut buf = vec![0u8; (size * size * 4) as usize];
    let s = size as f32;
    let sub: i32 = if size <= 64 { 4 } else { 2 };
    let sub_f = sub as f32;
    let inv_samples = 1.0 / (sub_f * sub_f);

    for py in 0..size {
        for px in 0..size {
            let mut acc_r = 0.0_f32;
            let mut acc_g = 0.0_f32;
            let mut acc_b = 0.0_f32;
            let mut acc_a = 0.0_f32;

            for sy in 0..sub {
                for sx in 0..sub {
                    let u = (px as f32 + (sx as f32 + 0.5) / sub_f) / s;
                    let v = (py as f32 + (sy as f32 + 0.5) / sub_f) / s;
                    let (r, g, b, a) = sample_emblem(u, v);
                    acc_r += r * a;
                    acc_g += g * a;
                    acc_b += b * a;
                    acc_a += a;
                }
            }

            let out_a = acc_a * inv_samples;
            let idx = ((py * size + px) * 4) as usize;
            if out_a > 0.001 {
                let inv_a = 1.0 / (out_a / inv_samples);
                buf[idx] = (acc_r * inv_a).round().clamp(0.0, 255.0) as u8;
                buf[idx + 1] = (acc_g * inv_a).round().clamp(0.0, 255.0) as u8;
                buf[idx + 2] = (acc_b * inv_a).round().clamp(0.0, 255.0) as u8;
                buf[idx + 3] = (out_a * 255.0).round().clamp(0.0, 255.0) as u8;
            }
        }
    }

    buf
}

pub fn window_icon_data() -> egui::IconData {
    egui::IconData {
        rgba: render_app_icon_rgba(64),
        width: 64,
        height: 64,
    }
}

fn sdf_rounded_rect(u: f32, v: f32, cx: f32, cy: f32, hx: f32, hy: f32, r: f32) -> f32 {
    let qx = (u - cx).abs() - hx + r;
    let qy = (v - cy).abs() - hy + r;
    let ox = qx.max(0.0);
    let oy = qy.max(0.0);
    (ox * ox + oy * oy).sqrt() + qx.max(qy).min(0.0) - r
}

fn sample_emblem(u: f32, v: f32) -> (f32, f32, f32, f32) {
    // Outer rounded badge
    let outer_d = sdf_rounded_rect(u, v, 0.5, 0.5, 0.46, 0.46, 0.21);
    if outer_d > 0.0 {
        return (0.0, 0.0, 0.0, 0.0);
    }

    // Cyan gradient border (#38BDF8 -> #0284C7)
    let border_thickness = 0.055;
    if outer_d > -border_thickness {
        let t = (u * 0.5 + v * 0.5).clamp(0.0, 1.0);
        let r = 56.0 + (2.0 - 56.0) * t;
        let g = 189.0 + (132.0 - 189.0) * t;
        let b = 248.0 + (199.0 - 248.0) * t;
        return (r, g, b, 1.0);
    }

    // Dark-navy interior (#0F172A -> #1E293B subtle diagonal gradient)
    let bg_t = (v * 0.8 + u * 0.2).clamp(0.0, 1.0);
    let mut color = (
        15.0 + 15.0 * bg_t,
        23.0 + 18.0 * bg_t,
        42.0 + 17.0 * bg_t,
    );

    // Three protocol indicator dots at bottom-right
    let dots: [(f32, f32, f32, (f32, f32, f32)); 3] = [
        (0.55, 0.77, 0.058, (56.0, 189.0, 248.0)), // WebDAV cyan
        (0.69, 0.77, 0.058, (34.0, 197.0, 94.0)),  // SFTP green
        (0.82, 0.77, 0.052, (168.0, 85.0, 247.0)), // FTP violet
    ];
    for (dx, dy, dr, dc) in dots {
        let dist = ((u - dx) * (u - dx) + (v - dy) * (v - dy)).sqrt();
        if dist <= dr {
            color = dc;
        }
    }

    // Stylized geometric "P" (vertical stem + rounded loop minus inner hole)
    let stem = sdf_rounded_rect(u, v, 0.31, 0.50, 0.085, 0.30, 0.03);
    let bowl_outer = sdf_rounded_rect(u, v, 0.48, 0.365, 0.24, 0.165, 0.145);
    let bowl_inner = sdf_rounded_rect(u, v, 0.47, 0.365, 0.12, 0.075, 0.065);
    let p_sdf = stem.min(bowl_outer.max(-bowl_inner));

    if p_sdf <= 0.0 {
        let pt = ((v - 0.20) / 0.60).clamp(0.0, 1.0);
        // Bright crisp white-cyan top fading to vivid sky cyan bottom
        color = (
            240.0 + (56.0 - 240.0) * pt,
            249.0 + (189.0 - 249.0) * pt,
            255.0 + (248.0 - 255.0) * pt,
        );
    }

    (color.0, color.1, color.2, 1.0)
}
