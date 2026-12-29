use egui::RichText;
use ipnet::IpNet;
use std::net::IpAddr;

use crate::config::models::{IpFilterMode, SecurityConfig};
use crate::core::auth::BannedIpInfo;
use crate::ui::{
    colors, glass_accent_button, glass_card, glass_small_button, glass_subpanel, section_header,
};

pub enum SecurityAction {
    SaveSecurity(SecurityConfig),
    UnbanIp(IpAddr),
    UnbanAll,
}

#[derive(Default)]
pub struct SecurityViewState {
    pub new_allow_cidr: String,
    pub new_block_cidr: String,
    pub cidr_error: Option<String>,
}

pub fn render_security_view(
    ui: &mut egui::Ui,
    state: &mut SecurityViewState,
    config: &mut SecurityConfig,
    banned_ips: &[BannedIpInfo],
) -> Option<SecurityAction> {
    let mut action: Option<SecurityAction> = None;
    let mut dirty = false;

    section_header(
        ui,
        "Keamanan Jaringan, Filter IP & Anti Brute-Force",
        Some("Batasi akses berdasarkan subnet CIDR dan blokir otomatis percobaan login berulang"),
    );
    ui.add_space(12.0);

    egui::ScrollArea::vertical().show(ui, |ui| {
        // 1. IP Filter (CIDR Whitelist / Blacklist)
        glass_card(ui, Some(colors::ACCENT_CYAN), |ui| {
            ui.label(
                RichText::new("IP Filter Mode (CIDR)")
                    .color(colors::TEXT_PRIMARY)
                    .strong()
                    .size(14.5),
            );
            ui.add_space(4.0);
            let prev = config.ip_filter_mode;
            egui::ComboBox::from_id_salt("ip_filter_mode_combo")
                .selected_text(config.ip_filter_mode.label())
                .show_ui(ui, |ui| {
                    ui.selectable_value(
                        &mut config.ip_filter_mode,
                        IpFilterMode::Disabled,
                        IpFilterMode::Disabled.label(),
                    );
                    ui.selectable_value(
                        &mut config.ip_filter_mode,
                        IpFilterMode::AllowList,
                        IpFilterMode::AllowList.label(),
                    );
                    ui.selectable_value(
                        &mut config.ip_filter_mode,
                        IpFilterMode::BlockList,
                        IpFilterMode::BlockList.label(),
                    );
                });
            if config.ip_filter_mode != prev {
                dirty = true;
            }

            ui.add_space(10.0);
            ui.columns(2, |cols| {
                // Allowed CIDRs
                glass_subpanel(&mut cols[0], |ui| {
                    ui.label(
                        RichText::new("Allowed CIDRs (Whitelist)")
                            .color(colors::STATUS_ON)
                            .strong(),
                    );
                    ui.add_space(4.0);
                    let mut remove_idx = None;
                    for (idx, cidr) in config.allowed_cidrs.iter().enumerate() {
                        ui.horizontal(|ui| {
                            ui.monospace(RichText::new(cidr).color(colors::ACCENT_CYAN));
                            if ui.add(glass_small_button("×", Some(colors::STATUS_ERR))).clicked() {
                                remove_idx = Some(idx);
                            }
                        });
                    }
                    if let Some(i) = remove_idx {
                        config.allowed_cidrs.remove(i);
                        dirty = true;
                    }
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut state.new_allow_cidr)
                                .desired_width(150.0)
                                .hint_text("192.168.110.0/24"),
                        );
                        if ui
                            .add(glass_accent_button("+ Tambah", colors::STATUS_ON))
                            .clicked()
                        {
                            let val = state.new_allow_cidr.trim();
                            if is_valid_cidr_or_ip(val) {
                                if !config.allowed_cidrs.contains(&val.to_string()) {
                                    config.allowed_cidrs.push(val.to_string());
                                    dirty = true;
                                }
                                state.new_allow_cidr.clear();
                                state.cidr_error = None;
                            } else {
                                state.cidr_error =
                                    Some(format!("CIDR/IP tidak valid: '{}'", val));
                            }
                        }
                    });
                });

                // Blocked CIDRs
                glass_subpanel(&mut cols[1], |ui| {
                    ui.label(
                        RichText::new("Blocked CIDRs (Blacklist)")
                            .color(colors::STATUS_ERR)
                            .strong(),
                    );
                    ui.add_space(4.0);
                    let mut remove_b = None;
                    for (idx, cidr) in config.blocked_cidrs.iter().enumerate() {
                        ui.horizontal(|ui| {
                            ui.monospace(RichText::new(cidr).color(colors::STATUS_ERR));
                            if ui.add(glass_small_button("×", Some(colors::STATUS_ERR))).clicked() {
                                remove_b = Some(idx);
                            }
                        });
                    }
                    if let Some(i) = remove_b {
                        config.blocked_cidrs.remove(i);
                        dirty = true;
                    }
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut state.new_block_cidr)
                                .desired_width(150.0)
                                .hint_text("10.0.0.50/32"),
                        );
                        if ui
                            .add(glass_accent_button("+ Blokir", colors::STATUS_ERR))
                            .clicked()
                        {
                            let val = state.new_block_cidr.trim();
                            if is_valid_cidr_or_ip(val) {
                                if !config.blocked_cidrs.contains(&val.to_string()) {
                                    config.blocked_cidrs.push(val.to_string());
                                    dirty = true;
                                }
                                state.new_block_cidr.clear();
                                state.cidr_error = None;
                            } else {
                                state.cidr_error =
                                    Some(format!("CIDR/IP tidak valid: '{}'", val));
                            }
                        }
                    });
                });
            });

            if let Some(err) = &state.cidr_error {
                ui.add_space(6.0);
                ui.label(RichText::new(err).color(colors::STATUS_ERR));
            }
        });

        ui.add_space(12.0);

        // 2. Rate Limiting & Auto-Ban Policy
        glass_card(ui, Some(colors::ACCENT_INDIGO), |ui| {
            ui.label(
                RichText::new("Rate Limiting & Auto-Ban Brute-Force")
                    .color(colors::TEXT_PRIMARY)
                    .strong()
                    .size(14.5),
            );
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.label("Maks. gagal login:");
                if ui
                    .add(egui::DragValue::new(&mut config.max_failed_attempts).range(1..=50))
                    .changed()
                {
                    dirty = true;
                }
                ui.label("dalam (detik):");
                if ui
                    .add(egui::DragValue::new(&mut config.fail_window_secs).range(10..=3600))
                    .changed()
                {
                    dirty = true;
                }
                ui.label("Durasi ban (detik):");
                if ui
                    .add(egui::DragValue::new(&mut config.ban_duration_secs).range(30..=86400))
                    .changed()
                {
                    dirty = true;
                }
            });
        });

        ui.add_space(12.0);

        // 3. Banned IP List + Manual Unban
        glass_card(
            ui,
            if banned_ips.is_empty() {
                None
            } else {
                Some(colors::STATUS_ERR)
            },
            |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("IP Terblokir Sementara ({})", banned_ips.len()))
                            .color(colors::TEXT_PRIMARY)
                            .strong()
                            .size(14.5),
                    );
                    if !banned_ips.is_empty()
                        && ui
                            .add(glass_small_button("Unban Semua", Some(colors::STATUS_ON)))
                            .clicked()
                    {
                        action = Some(SecurityAction::UnbanAll);
                    }
                });
                ui.add_space(6.0);

                if banned_ips.is_empty() {
                    ui.label(
                        RichText::new("Tidak ada IP yang sedang diblokir.")
                            .color(colors::TEXT_MUTED)
                            .size(12.0),
                    );
                } else {
                    for info in banned_ips {
                        glass_subpanel(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.monospace(
                                    RichText::new(info.ip.to_string())
                                        .color(colors::STATUS_ERR)
                                        .strong(),
                                );
                                ui.label(&info.reason);
                                ui.label(
                                    RichText::new(format!(
                                        "sampai {}",
                                        info.expires_at.format("%H:%M:%S")
                                    ))
                                    .color(colors::TEXT_MUTED)
                                    .size(11.5),
                                );
                                if ui
                                    .add(glass_small_button("Unban", Some(colors::STATUS_ON)))
                                    .clicked()
                                {
                                    action = Some(SecurityAction::UnbanIp(info.ip));
                                }
                            });
                        });
                        ui.add_space(4.0);
                    }
                }
            },
        );
    });

    if dirty && action.is_none() {
        action = Some(SecurityAction::SaveSecurity(config.clone()));
    }

    action
}

fn is_valid_cidr_or_ip(s: &str) -> bool {
    s.parse::<IpNet>().is_ok() || s.parse::<IpAddr>().is_ok()
}
