use egui::{Color32, RichText};
use std::collections::HashMap;

use crate::config::models::ServerProfile;
use crate::network::firewall::{build_manual_admin_commands, FirewallRuleStatus};
use crate::network::interfaces::{check_port_available, NetworkInterfaceInfo, PortCheckResult};
use crate::ui::{
    colors, glass_accent_button, glass_card, glass_small_button, glass_subpanel, pill_badge,
    section_header,
};

pub enum NetworkAction {
    RefreshInterfacesAndFirewall,
    AddSubnetToWhitelist(String),
    ApplyFirewall(String),
    RemoveFirewall(String),
    RunSelfTest(String),
}

#[derive(Default)]
pub struct NetworkViewState {
    pub test_bind_ip: String,
    pub test_port: u16,
    pub last_port_check: Option<PortCheckResult>,
    pub last_firewall_msg: Option<String>,
}

pub fn render_network_view(
    ui: &mut egui::Ui,
    state: &mut NetworkViewState,
    interfaces: &[NetworkInterfaceInfo],
    profiles: &[ServerProfile],
    firewall_statuses: &HashMap<String, FirewallRuleStatus>,
    firewall_busy: bool,
) -> Option<NetworkAction> {
    let mut action: Option<NetworkAction> = None;

    if state.test_bind_ip.is_empty() {
        state.test_bind_ip = "0.0.0.0".to_string();
        state.test_port = 5000;
    }

    ui.horizontal(|ui| {
        section_header(
            ui,
            "Cross-Gateway Network & Windows Firewall",
            Some("Deteksi adapter aktif, cek bentrok port, dan buka aturan Windows Firewall lintas segmen IP"),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .add(glass_accent_button(
                    "Refresh Adapter & Firewall",
                    colors::ACCENT_CYAN,
                ))
                .clicked()
            {
                action = Some(NetworkAction::RefreshInterfacesAndFirewall);
            }
        });
    });

    ui.add_space(12.0);

    egui::ScrollArea::vertical().show(ui, |ui| {
        // 1. Adapter & Gateway Inspector
        glass_card(ui, Some(colors::ACCENT_CYAN), |ui| {
            ui.label(
                RichText::new("Adapter IPv4 Aktif")
                    .color(colors::TEXT_PRIMARY)
                    .strong()
                    .size(14.5),
            );
            ui.add_space(6.0);
            for iface in interfaces {
                ui.horizontal_wrapped(|ui| {
                    pill_badge(
                        ui,
                        if iface.is_default_route {
                            "UTAMA"
                        } else {
                            &iface.kind_hint
                        },
                        if iface.is_default_route {
                            Color32::from_rgb(16, 84, 58)
                        } else if iface.kind_hint == "LAN" || iface.kind_hint == "Wi-Fi" {
                            Color32::from_rgb(14, 64, 110)
                        } else {
                            Color32::from_rgb(40, 52, 74)
                        },
                        if iface.is_default_route {
                            colors::STATUS_ON
                        } else if iface.kind_hint == "LAN" || iface.kind_hint == "Wi-Fi" {
                            colors::ACCENT_CYAN
                        } else {
                            colors::TEXT_SECONDARY
                        },
                    );
                    ui.monospace(
                        RichText::new(iface.cidr_display())
                            .color(colors::ACCENT_CYAN)
                            .strong(),
                    );
                    ui.label(RichText::new(&iface.name).color(colors::TEXT_MUTED));
                    if let Some(subnet) = iface.subnet_cidr() {
                        if !iface.is_loopback
                            && !iface.is_apipa()
                            && ui
                                .add(glass_small_button(
                                    &format!("+ Whitelist {}", subnet),
                                    Some(colors::ACCENT_TEAL),
                                ))
                                .clicked()
                        {
                            action = Some(NetworkAction::AddSubnetToWhitelist(subnet));
                        }
                    }
                });
                ui.add_space(3.0);
            }
        });

        ui.add_space(12.0);

        // 2. Port Conflict Pre-Check Tool
        glass_card(ui, None, |ui| {
            ui.label(
                RichText::new("Port Conflict Pre-Check")
                    .color(colors::TEXT_PRIMARY)
                    .strong()
                    .size(14.5),
            );
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Bind IP:").color(colors::TEXT_SECONDARY));
                ui.add(egui::TextEdit::singleline(&mut state.test_bind_ip).desired_width(130.0));
                ui.label(RichText::new("Port:").color(colors::TEXT_SECONDARY));
                ui.add(egui::DragValue::new(&mut state.test_port).range(1..=65535));
                if ui
                    .add(glass_accent_button("Cek Port", colors::ACCENT_CYAN))
                    .clicked()
                {
                    state.last_port_check =
                        Some(check_port_available(&state.test_bind_ip, state.test_port));
                }
            });
            if let Some(res) = &state.last_port_check {
                ui.add_space(4.0);
                let color = if res.available {
                    colors::STATUS_ON
                } else {
                    colors::STATUS_ERR
                };
                let extra = res
                    .suggested_port
                    .map(|p| format!("  |  Saran port bebas: {}", p))
                    .unwrap_or_default();
                ui.label(RichText::new(format!("{}{}", res.message, extra)).color(color));
            }
        });

        ui.add_space(12.0);

        // 3. 1-Click Windows Firewall Manager (native netsh.exe, zero PowerShell)
        glass_card(ui, Some(colors::ACCENT_TEAL), |ui| {
            ui.label(
                RichText::new("1-Click Windows Firewall Manager (Native netsh.exe)")
                    .color(colors::TEXT_PRIMARY)
                    .strong()
                    .size(14.5),
            );
            ui.label(
                RichText::new("Menggunakan netsh.exe bawaan Windows (tanpa PowerShell) untuk menghapus aturan BLOCK/LocalSubnet dan membuka Inbound ALLOW TCP dengan remoteip=any, profile=any, edge=yes.")
                    .color(colors::TEXT_MUTED)
                    .size(12.0),
            );
            ui.add_space(8.0);

            if let Some(msg) = &state.last_firewall_msg {
                ui.label(RichText::new(msg).color(colors::ACCENT_CYAN).size(12.0));
                ui.add_space(6.0);
            }

            for profile in profiles {
                let fw_status = firewall_statuses
                    .get(&profile.id)
                    .cloned()
                    .unwrap_or(FirewallRuleStatus::Missing);

                glass_subpanel(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(&profile.name).strong().size(14.0));
                        ui.monospace(
                            RichText::new(format!("TCP: {}", profile.firewall_ports_spec()))
                                .color(colors::ACCENT_CYAN),
                        );
                        let (bg, fg) = match &fw_status {
                            FirewallRuleStatus::ConfiguredAnyIp => {
                                (Color32::from_rgb(16, 84, 58), colors::STATUS_ON)
                            }
                            FirewallRuleStatus::ConfiguredRestricted => {
                                (Color32::from_rgb(120, 62, 14), colors::STATUS_WARN)
                            }
                            FirewallRuleStatus::NonWindowsPlatform => {
                                (Color32::from_rgb(40, 52, 74), colors::TEXT_MUTED)
                            }
                            _ => (Color32::from_rgb(127, 29, 29), colors::STATUS_ERR),
                        };
                        pill_badge(ui, &fw_status.label(), bg, fg);
                    });

                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        let btn_label = if firewall_busy {
                            "Memproses UAC..."
                        } else {
                            "Buka Akses Lintas Gateway (Firewall)"
                        };
                        if ui
                            .add_enabled(
                                !firewall_busy,
                                glass_accent_button(btn_label, colors::STATUS_ON),
                            )
                            .clicked()
                        {
                            action = Some(NetworkAction::ApplyFirewall(profile.id.clone()));
                        }
                        if ui
                            .add(glass_small_button("Copy Perintah Admin", None))
                            .clicked()
                        {
                            let exe = std::env::current_exe().ok();
                            let cmds = build_manual_admin_commands(profile, exe.as_deref());
                            ui.ctx().copy_text(cmds);
                            state.last_firewall_msg = Some(
                                "Perintah netsh disalin! Paste di CMD (Run as Administrator)."
                                    .to_string(),
                            );
                        }
                        if ui
                            .add_enabled(
                                !firewall_busy,
                                glass_small_button("Hapus Rule", Some(colors::STATUS_ERR)),
                            )
                            .clicked()
                        {
                            action = Some(NetworkAction::RemoveFirewall(profile.id.clone()));
                        }
                        if ui
                            .add(glass_small_button("Uji Sendiri", Some(colors::ACCENT_CYAN)))
                            .clicked()
                        {
                            action = Some(NetworkAction::RunSelfTest(profile.id.clone()));
                        }
                    });

                    ui.add_space(4.0);
                    ui.collapsing("Lihat perintah netsh manual", |ui| {
                        let exe = std::env::current_exe().ok();
                        ui.monospace(build_manual_admin_commands(profile, exe.as_deref()));
                    });
                });
                ui.add_space(8.0);
            }
        });
    });

    action
}
