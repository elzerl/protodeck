use egui::{Color32, CornerRadius, RichText, Stroke};
use std::collections::HashMap;

use crate::config::models::ServerProfile;
use crate::network::firewall::{build_netsh_add_command, FirewallRuleStatus};
use crate::network::interfaces::{check_port_available, NetworkInterfaceInfo, PortCheckResult};
use crate::ui::{colors, pill_badge};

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
        ui.heading(RichText::new("CROSS-GATEWAY NETWORK & WINDOWS FIREWALL").color(colors::TEXT_PRIMARY));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("Refresh Adapter & Firewall").clicked() {
                action = Some(NetworkAction::RefreshInterfacesAndFirewall);
            }
        });
    });

    ui.add_space(6.0);

    egui::ScrollArea::vertical().show(ui, |ui| {
        // 1. Adapter & Gateway Inspector
        egui::Frame::new()
            .fill(colors::BG_CARD)
            .stroke(Stroke::new(1.0_f32, colors::BORDER))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(egui::Margin::same(12))
            .show(ui, |ui| {
                ui.label(RichText::new("Adapter IPv4 Aktif").strong().size(14.0));
                ui.add_space(4.0);
                for iface in interfaces {
                    ui.horizontal(|ui| {
                        pill_badge(
                            ui,
                            if iface.is_default_route {
                                "UTAMA"
                            } else {
                                &iface.kind_hint
                            },
                            if iface.is_default_route {
                                Color32::from_rgb(22, 101, 52)
                            } else if iface.kind_hint == "LAN" || iface.kind_hint == "Wi-Fi" {
                                Color32::from_rgb(12, 74, 110)
                            } else {
                                Color32::from_rgb(51, 65, 85)
                            },
                            colors::TEXT_PRIMARY,
                        );
                        ui.monospace(RichText::new(iface.cidr_display()).color(colors::ACCENT_CYAN));
                        ui.label(RichText::new(&iface.name).color(colors::TEXT_MUTED));
                        if let Some(subnet) = iface.subnet_cidr() {
                            if !iface.is_loopback
                                && !iface.is_apipa()
                                && ui
                                    .small_button(format!("+ Whitelist {}", subnet))
                                    .clicked()
                            {
                                action = Some(NetworkAction::AddSubnetToWhitelist(subnet));
                            }
                        }
                    });
                }
            });

        ui.add_space(10.0);

        // 2. Port Conflict Pre-Check Tool
        egui::Frame::new()
            .fill(colors::BG_CARD)
            .stroke(Stroke::new(1.0_f32, colors::BORDER))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(egui::Margin::same(12))
            .show(ui, |ui| {
                ui.label(RichText::new("Port Conflict Pre-Check").strong().size(14.0));
                ui.horizontal(|ui| {
                    ui.label("Bind IP:");
                    ui.add(egui::TextEdit::singleline(&mut state.test_bind_ip).desired_width(120.0));
                    ui.label("Port:");
                    ui.add(egui::DragValue::new(&mut state.test_port).range(1..=65535));
                    if ui.button("Cek Port").clicked() {
                        state.last_port_check =
                            Some(check_port_available(&state.test_bind_ip, state.test_port));
                    }
                });
                if let Some(res) = &state.last_port_check {
                    let color = if res.available {
                        colors::STATUS_ON
                    } else {
                        colors::STATUS_ERR
                    };
                    let extra = res
                        .suggested_port
                        .map(|p| format!(" | Saran port bebas: {}", p))
                        .unwrap_or_default();
                    ui.label(RichText::new(format!("{}{}", res.message, extra)).color(color));
                }
            });

        ui.add_space(10.0);

        // 3. 1-Click Windows Firewall Manager (remoteip=any via PowerShell EncodedCommand)
        egui::Frame::new()
            .fill(colors::BG_CARD)
            .stroke(Stroke::new(1.0_f32, colors::BORDER))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(egui::Margin::same(12))
            .show(ui, |ui| {
                ui.label(
                    RichText::new("1-Click Windows Firewall Manager (remoteip=any)")
                        .strong()
                        .size(14.0),
                );
                ui.label(
                    RichText::new("Otomatis menghapus aturan BLOCK untuk protodeck.exe dan membuat aturan Inbound ALLOW TCP (Profile Any, RemoteIP Any) melalui UAC elevation.")
                        .color(colors::TEXT_MUTED)
                        .size(12.0),
                );
                ui.add_space(6.0);

                if let Some(msg) = &state.last_firewall_msg {
                    ui.label(RichText::new(msg).color(colors::ACCENT_CYAN).size(12.0));
                    ui.add_space(4.0);
                }

                for profile in profiles {
                    let fw_status = firewall_statuses
                        .get(&profile.id)
                        .cloned()
                        .unwrap_or(FirewallRuleStatus::Missing);

                    egui::Frame::new()
                        .fill(colors::BG_BASE)
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(egui::Margin::same(10))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&profile.name).strong());
                                ui.monospace(format!("TCP: {}", profile.firewall_ports_spec()));
                                let (bg, fg) = match &fw_status {
                                    FirewallRuleStatus::ConfiguredAnyIp => {
                                        (Color32::from_rgb(22, 101, 52), Color32::WHITE)
                                    }
                                    FirewallRuleStatus::ConfiguredRestricted => {
                                        (Color32::from_rgb(146, 64, 14), Color32::WHITE)
                                    }
                                    FirewallRuleStatus::NonWindowsPlatform => {
                                        (Color32::from_rgb(51, 65, 85), colors::TEXT_MUTED)
                                    }
                                    _ => (Color32::from_rgb(153, 27, 27), Color32::WHITE),
                                };
                                pill_badge(ui, &fw_status.label(), bg, fg);
                            });

                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                let btn_label = if firewall_busy {
                                    "Memproses UAC..."
                                } else {
                                    "Buka Akses Lintas Gateway (Firewall)"
                                };
                                if ui
                                    .add_enabled(
                                        !firewall_busy,
                                        egui::Button::new(
                                            RichText::new(btn_label)
                                                .color(colors::STATUS_ON)
                                                .strong(),
                                        ),
                                    )
                                    .clicked()
                                {
                                    action = Some(NetworkAction::ApplyFirewall(profile.id.clone()));
                                }
                                if ui
                                    .add_enabled(
                                        !firewall_busy,
                                        egui::Button::new("Hapus Rule").small(),
                                    )
                                    .clicked()
                                {
                                    action = Some(NetworkAction::RemoveFirewall(profile.id.clone()));
                                }
                                if ui.small_button("Uji Sendiri").clicked() {
                                    action = Some(NetworkAction::RunSelfTest(profile.id.clone()));
                                }
                            });

                            ui.collapsing("Lihat perintah netsh (setara)", |ui| {
                                ui.monospace(build_netsh_add_command(profile));
                            });
                        });
                    ui.add_space(6.0);
                }
            });
    });

    action
}
