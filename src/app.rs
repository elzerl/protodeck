use eframe::egui;
use egui::RichText;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

use crate::config::models::{AppConfig, SecurityConfig, ServerProfile, UserAccount};
use crate::config::ConfigStore;
use crate::core::auth::{hash_password, SecurityGuard};
use crate::core::manager::ProfileRunState;
use crate::core::telemetry::{LogLevel, TelemetryHub};
use crate::network::firewall::{
    apply_cross_gateway_firewall_rule, check_profile_firewall_rule, open_url_in_browser,
    remove_profile_firewall_rule, set_windows_auto_start, FirewallRuleStatus,
};
use crate::network::interfaces::{
    discover_interfaces, primary_lan_ip, NetworkInterfaceInfo,
};
use crate::network::selftest::{run_profile_self_test, SelfTestReport};
use crate::ui::logs_view::{render_logs_view, LogsViewState};
use crate::ui::monitor_view::render_monitor_view;
use crate::ui::network_view::{render_network_view, NetworkAction, NetworkViewState};
use crate::ui::profiles_view::{render_profiles_view, ProfileAction, ProfilesViewState};
use crate::ui::security_view::{render_security_view, SecurityAction, SecurityViewState};
use crate::ui::settings_view::{render_settings_view, SettingsAction};
use crate::ui::sidebar::render_sidebar;
use crate::ui::tray::{SystemTrayManager, TrayCommand};
use crate::ui::{
    apply_dark_theme, colors, glass_accent_button, paint_aurora_backdrop, paint_brand_emblem,
    pill_badge, status_dot_glow, ActiveTab,
};

/// Commands dispatched from UI thread to decoupled Tokio backend runtime via unbounded mpsc channel.
#[derive(Debug)]
pub enum BackendCommand {
    StartProfile {
        profile: ServerProfile,
        users: Vec<UserAccount>,
    },
    StopProfile {
        profile_id: String,
    },
    StartAll {
        profiles: Vec<ServerProfile>,
        users: Vec<UserAccount>,
    },
    StopAll,
    RunSelfTest {
        profile: ServerProfile,
        users: Vec<UserAccount>,
        security_cfg: SecurityConfig,
        banned_count: usize,
        display_ip: String,
        is_running: bool,
    },
    Shutdown,
}

#[derive(Debug)]
pub enum UiEvent {
    SelfTestCompleted(SelfTestReport),
    FirewallCompleted {
        profile_id: String,
        message: String,
        is_error: bool,
        new_status: FirewallRuleStatus,
    },
}

pub struct ProtoDeckApp {
    store: ConfigStore,
    config: AppConfig,
    security: SecurityGuard,
    telemetry: TelemetryHub,
    cmd_tx: mpsc::UnboundedSender<BackendCommand>,
    status_rx: watch::Receiver<HashMap<String, ProfileRunState>>,
    ui_event_tx: mpsc::UnboundedSender<UiEvent>,
    ui_event_rx: mpsc::UnboundedReceiver<UiEvent>,

    active_tab: ActiveTab,
    interfaces: Vec<NetworkInterfaceInfo>,
    selected_display_ip: String,
    firewall_statuses: HashMap<String, FirewallRuleStatus>,
    firewall_busy: bool,
    selftest_running: bool,

    profiles_state: ProfilesViewState,
    users_state: crate::ui::users_view::UsersViewState,
    network_state: NetworkViewState,
    security_state: SecurityViewState,
    logs_state: LogsViewState,
    startup_status_msg: Option<String>,

    tray: Option<SystemTrayManager>,
    allow_close: bool,
    start_hidden_pending: bool,
    last_repaint: Instant,
}

impl ProtoDeckApp {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        store: ConfigStore,
        config: AppConfig,
        security: SecurityGuard,
        telemetry: TelemetryHub,
        cmd_tx: mpsc::UnboundedSender<BackendCommand>,
        status_rx: watch::Receiver<HashMap<String, ProfileRunState>>,
        ui_event_tx: mpsc::UnboundedSender<UiEvent>,
        ui_event_rx: mpsc::UnboundedReceiver<UiEvent>,
        start_minimized: bool,
    ) -> Self {
        apply_dark_theme(&cc.egui_ctx);

        let interfaces = discover_interfaces();
        // Only honor saved preferred_display_ip if it still exists and is neither loopback nor APIPA.
        let selected_display_ip = config
            .general
            .preferred_display_ip
            .clone()
            .filter(|ip| {
                !ip.is_empty()
                    && interfaces
                        .iter()
                        .any(|i| i.ip.to_string() == *ip && !i.is_loopback && !i.is_apipa())
            })
            .unwrap_or_else(|| primary_lan_ip(&interfaces));

        let mut firewall_statuses = HashMap::new();
        for p in &config.profiles {
            firewall_statuses.insert(p.id.clone(), check_profile_firewall_rule(p));
        }

        // Trigger auto-start profiles
        let auto_profiles: Vec<ServerProfile> = config
            .profiles
            .iter()
            .filter(|p| p.auto_start)
            .cloned()
            .collect();
        if !auto_profiles.is_empty() {
            let _ = cmd_tx.send(BackendCommand::StartAll {
                profiles: auto_profiles,
                users: config.users.clone(),
            });
        }

        let tray = SystemTrayManager::try_new();
        let start_hidden_pending =
            (start_minimized || config.general.start_minimized) && tray.is_some();

        Self {
            store,
            config,
            security,
            telemetry,
            cmd_tx,
            status_rx,
            ui_event_tx,
            ui_event_rx,
            active_tab: ActiveTab::Profiles,
            interfaces,
            selected_display_ip,
            firewall_statuses,
            firewall_busy: false,
            selftest_running: false,
            profiles_state: ProfilesViewState::default(),
            users_state: crate::ui::users_view::UsersViewState::default(),
            network_state: NetworkViewState::default(),
            security_state: SecurityViewState::default(),
            logs_state: LogsViewState::default(),
            startup_status_msg: None,
            tray,
            allow_close: false,
            start_hidden_pending,
            last_repaint: Instant::now(),
        }
    }

    fn save_config(&self) {
        if let Err(err) = self.store.save(&self.config) {
            self.telemetry.log(
                LogLevel::Error,
                None,
                None,
                format!("Failed to save config.toml: {}", err),
            );
        }
    }

    fn refresh_network_and_firewall(&mut self) {
        self.interfaces = discover_interfaces();
        self.firewall_statuses.clear();
        for p in &self.config.profiles {
            self.firewall_statuses
                .insert(p.id.clone(), check_profile_firewall_rule(p));
        }
        if !self.interfaces.iter().any(|i| {
            i.ip.to_string() == self.selected_display_ip && !i.is_loopback && !i.is_apipa()
        }) {
            self.selected_display_ip = primary_lan_ip(&self.interfaces);
        }
    }

    fn trigger_self_test(&mut self, profile_id: &str, statuses: &HashMap<String, ProfileRunState>) {
        let Some(profile) = self.config.profiles.iter().find(|p| p.id == profile_id).cloned() else {
            return;
        };
        let is_running = statuses
            .get(profile_id)
            .map(|s| s.is_running())
            .unwrap_or(false);
        self.selftest_running = true;
        self.profiles_state.selftest_open = true;
        let _ = self.cmd_tx.send(BackendCommand::RunSelfTest {
            profile,
            users: self.config.users.clone(),
            security_cfg: self.config.security.clone(),
            banned_count: self.security.list_banned().len(),
            display_ip: self.selected_display_ip.clone(),
            is_running,
        });
    }

    fn trigger_firewall_apply(&mut self, profile_id: &str) {
        if self.firewall_busy {
            return;
        }
        let Some(profile) = self.config.profiles.iter().find(|p| p.id == profile_id).cloned() else {
            return;
        };
        self.firewall_busy = true;
        self.network_state.last_firewall_msg =
            Some("Menunggu konfirmasi UAC & menerapkan aturan Firewall...".to_string());
        self.profiles_state.copied_toast = Some((
            "Menunggu konfirmasi UAC untuk membuka Windows Firewall...".to_string(),
            Instant::now(),
        ));

        let tx = self.ui_event_tx.clone();
        let pid = profile.id.clone();
        std::thread::spawn(move || {
            let (message, is_error) = match apply_cross_gateway_firewall_rule(&profile) {
                Ok(msg) => (msg, false),
                Err(err) => (format!("Firewall UAC gagal: {}", err), true),
            };
            let new_status = check_profile_firewall_rule(&profile);
            let _ = tx.send(UiEvent::FirewallCompleted {
                profile_id: pid,
                message,
                is_error,
                new_status,
            });
        });
    }

    fn trigger_firewall_remove(&mut self, profile_id: &str) {
        if self.firewall_busy {
            return;
        }
        let Some(profile) = self.config.profiles.iter().find(|p| p.id == profile_id).cloned() else {
            return;
        };
        self.firewall_busy = true;
        self.network_state.last_firewall_msg =
            Some("Menunggu konfirmasi UAC & menghapus aturan Firewall...".to_string());

        let tx = self.ui_event_tx.clone();
        let pid = profile.id.clone();
        std::thread::spawn(move || {
            let (message, is_error) = match remove_profile_firewall_rule(&profile) {
                Ok(msg) => (msg, false),
                Err(err) => (format!("Gagal hapus rule: {}", err), true),
            };
            let new_status = check_profile_firewall_rule(&profile);
            let _ = tx.send(UiEvent::FirewallCompleted {
                profile_id: pid,
                message,
                is_error,
                new_status,
            });
        });
    }

    fn drain_ui_events(&mut self, statuses: &HashMap<String, ProfileRunState>) {
        while let Ok(ev) = self.ui_event_rx.try_recv() {
            match ev {
                UiEvent::SelfTestCompleted(report) => {
                    self.selftest_running = false;
                    self.profiles_state.selftest_open = true;
                    self.profiles_state.selftest_report = Some(report);
                }
                UiEvent::FirewallCompleted {
                    profile_id,
                    message,
                    is_error,
                    new_status,
                } => {
                    self.firewall_busy = false;
                    self.firewall_statuses.insert(profile_id.clone(), new_status);
                    self.network_state.last_firewall_msg = Some(message.clone());
                    self.profiles_state.copied_toast = Some((message.clone(), Instant::now()));
                    self.telemetry.log(
                        if is_error {
                            LogLevel::Error
                        } else {
                            LogLevel::Info
                        },
                        None,
                        None,
                        message,
                    );
                    // Re-run self-test automatically if its modal is open for this profile
                    if self.profiles_state.selftest_open
                        && self
                            .profiles_state
                            .selftest_report
                            .as_ref()
                            .map(|r| r.profile_id == profile_id)
                            .unwrap_or(false)
                    {
                        self.trigger_self_test(&profile_id, statuses);
                    }
                }
            }
        }
    }

    fn handle_tray_events(&mut self, ctx: &egui::Context, statuses: &HashMap<String, ProfileRunState>) {
        let Some(tray) = &self.tray else {
            return;
        };
        while let Some(cmd) = tray.poll_command() {
            match cmd {
                TrayCommand::ShowWindow => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                TrayCommand::StartAll => {
                    let _ = self.cmd_tx.send(BackendCommand::StartAll {
                        profiles: self.config.profiles.clone(),
                        users: self.config.users.clone(),
                    });
                }
                TrayCommand::StopAll => {
                    let _ = self.cmd_tx.send(BackendCommand::StopAll);
                }
                TrayCommand::CopyActiveUrl => {
                    let active = self
                        .config
                        .profiles
                        .iter()
                        .find(|p| statuses.get(&p.id).map(|s| s.is_running()).unwrap_or(false))
                        .or_else(|| self.config.profiles.first());
                    if let Some(p) = active {
                        ctx.copy_text(p.connect_url(&self.selected_display_ip));
                    }
                }
                TrayCommand::Exit => {
                    let _ = self.cmd_tx.send(BackendCommand::Shutdown);
                    self.allow_close = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }
    }
}

impl eframe::App for ProtoDeckApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.start_hidden_pending {
            self.start_hidden_pending = false;
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }

        // Intercept window close (X) for Minimize-to-Tray on Windows
        if ctx.input(|i| i.viewport().close_requested()) {
            if self.config.general.minimize_to_tray && !self.allow_close && self.tray.is_some() {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            } else {
                let _ = self.cmd_tx.send(BackendCommand::Shutdown);
            }
        }

        let statuses = self.status_rx.borrow().clone();
        self.drain_ui_events(&statuses);
        self.handle_tray_events(ctx, &statuses);

        let telemetry_snap = self.telemetry.snapshot();
        let banned_ips = self.security.list_banned();

        // Keep live telemetry & tray polling crisp (4 Hz)
        if self.last_repaint.elapsed() >= Duration::from_millis(250) {
            self.last_repaint = Instant::now();
        }
        ctx.request_repaint_after(Duration::from_millis(250));

        // Paint atmospheric midnight aurora mesh behind all translucent glass panels
        paint_aurora_backdrop(ctx);

        // 1. TOP BAR (Frosted Glass Header)
        egui::TopBottomPanel::top("top_bar")
            .exact_height(56.0)
            .frame(
                egui::Frame::new()
                    .fill(colors::GLASS_TOPBAR)
                    .inner_margin(egui::Margin::symmetric(16, 8))
                    .stroke(egui::Stroke::new(1.0_f32, colors::DIVIDER)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    paint_brand_emblem(ui, 28.0);
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("ProtoDeck")
                            .color(colors::TEXT_PRIMARY)
                            .strong()
                            .size(17.5),
                    );
                    pill_badge(
                        ui,
                        "v1.0.3",
                        egui::Color32::from_rgb(14, 64, 110),
                        colors::ACCENT_CYAN,
                    );
                    ui.add_space(10.0);

                    // Frosted IP selector pill
                    egui::Frame::new()
                        .fill(egui::Color32::from_rgba_unmultiplied(255, 255, 255, 12))
                        .stroke(egui::Stroke::new(1.0_f32, colors::BORDER))
                        .corner_radius(egui::CornerRadius::same(10))
                        .inner_margin(egui::Margin::symmetric(10, 4))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("Active IP")
                                        .color(colors::TEXT_MUTED)
                                        .size(12.0),
                                );
                                egui::ComboBox::from_id_salt("active_ip_selector")
                                    .selected_text(
                                        RichText::new(&self.selected_display_ip)
                                            .monospace()
                                            .color(colors::ACCENT_CYAN)
                                            .strong(),
                                    )
                                    .show_ui(ui, |ui| {
                                        for iface in &self.interfaces {
                                            let ip_str = iface.ip.to_string();
                                            if ui
                                                .selectable_value(
                                                    &mut self.selected_display_ip,
                                                    ip_str.clone(),
                                                    iface.display_label(),
                                                )
                                                .changed()
                                            {
                                                self.config.general.preferred_display_ip =
                                                    Some(ip_str);
                                                self.save_config();
                                            }
                                        }
                                    });
                            });
                        });

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(glass_accent_button("Stop All", colors::STATUS_ERR))
                            .clicked()
                        {
                            let _ = self.cmd_tx.send(BackendCommand::StopAll);
                        }
                        if ui
                            .add(glass_accent_button("Start All", colors::STATUS_ON))
                            .clicked()
                        {
                            let _ = self.cmd_tx.send(BackendCommand::StartAll {
                                profiles: self.config.profiles.clone(),
                                users: self.config.users.clone(),
                            });
                        }
                    });
                });
            });

        // 2. BOTTOM STATUS BAR (Frosted Telemetry Strip)
        egui::TopBottomPanel::bottom("status_bar")
            .exact_height(32.0)
            .frame(
                egui::Frame::new()
                    .fill(colors::GLASS_STATUSBAR)
                    .inner_margin(egui::Margin::symmetric(16, 5))
                    .stroke(egui::Stroke::new(1.0_f32, colors::DIVIDER)),
            )
            .show(ctx, |ui| {
                let running_count = statuses.values().filter(|s| s.is_running()).count();
                let fw_summary = if self.firewall_statuses.values().any(|s| s.is_ok()) {
                    ("OK (Any IP)", colors::STATUS_ON)
                } else if cfg!(windows) {
                    ("Perlu Cek", colors::STATUS_WARN)
                } else {
                    ("Linux/Dev", colors::TEXT_MUTED)
                };

                ui.horizontal_centered(|ui| {
                    status_dot_glow(
                        ui,
                        if running_count > 0 {
                            colors::STATUS_ON
                        } else {
                            colors::STATUS_OFF
                        },
                        running_count > 0,
                    );
                    ui.label(
                        RichText::new(if running_count > 0 {
                            format!("Active ({} server)", running_count)
                        } else {
                            "Ready".to_string()
                        })
                        .color(if running_count > 0 {
                            colors::STATUS_ON
                        } else {
                            colors::TEXT_MUTED
                        })
                        .strong()
                        .size(12.0),
                    );
                    ui.separator();
                    ui.label(
                        RichText::new(format!("Connections: {}", telemetry_snap.active_connections))
                            .color(colors::TEXT_SECONDARY)
                            .size(12.0),
                    );
                    ui.separator();
                    ui.label(
                        RichText::new(format!("Up: {:.2} MB/s", telemetry_snap.total_up_mbps))
                            .color(colors::STATUS_ON)
                            .monospace()
                            .size(11.5),
                    );
                    ui.separator();
                    ui.label(
                        RichText::new(format!("Down: {:.2} MB/s", telemetry_snap.total_down_mbps))
                            .color(colors::ACCENT_CYAN)
                            .monospace()
                            .size(11.5),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!("Firewall: {}", fw_summary.0))
                                .color(fw_summary.1)
                                .strong()
                                .size(11.5),
                        );
                    });
                });
            });

        // 3. LEFT SIDEBAR (Translucent Glass Rail)
        egui::SidePanel::left("left_sidebar")
            .exact_width(228.0)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(colors::GLASS_SIDEBAR)
                    .inner_margin(egui::Margin::symmetric(12, 12))
                    .stroke(egui::Stroke::new(1.0_f32, colors::DIVIDER)),
            )
            .show(ctx, |ui| {
                render_sidebar(
                    ui,
                    &mut self.active_tab,
                    &self.config.profiles,
                    &statuses,
                    telemetry_snap.active_connections,
                    banned_ips.len(),
                );
            });

        // 4. MAIN WORKSPACE (Transparent over Aurora Backdrop)
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(egui::Color32::TRANSPARENT)
                    .inner_margin(egui::Margin::same(18)),
            )
            .show(ctx, |ui| match self.active_tab {
            ActiveTab::Profiles => {
                if let Some(act) = render_profiles_view(
                    ctx,
                    ui,
                    &mut self.profiles_state,
                    &self.config.profiles,
                    &self.config.users,
                    &self.interfaces,
                    &statuses,
                    &self.firewall_statuses,
                    self.firewall_busy,
                    self.selftest_running,
                    &self.selected_display_ip,
                    &self.telemetry,
                ) {
                    match act {
                        ProfileAction::Start(pid) => {
                            if let Some(p) = self.config.profiles.iter().find(|p| p.id == pid) {
                                let _ = self.cmd_tx.send(BackendCommand::StartProfile {
                                    profile: p.clone(),
                                    users: self.config.users.clone(),
                                });
                            }
                        }
                        ProfileAction::Stop(pid) => {
                            let _ = self.cmd_tx.send(BackendCommand::StopProfile { profile_id: pid });
                        }
                        ProfileAction::SaveProfile { profile, is_new } => {
                            if is_new {
                                self.config.profiles.push(profile.clone());
                            } else if let Some(existing) =
                                self.config.profiles.iter_mut().find(|p| p.id == profile.id)
                            {
                                *existing = profile.clone();
                            }
                            self.firewall_statuses
                                .insert(profile.id.clone(), check_profile_firewall_rule(&profile));
                            self.save_config();
                        }
                        ProfileAction::DeleteProfile(pid) => {
                            let _ = self
                                .cmd_tx
                                .send(BackendCommand::StopProfile { profile_id: pid.clone() });
                            self.config.profiles.retain(|p| p.id != pid);
                            self.firewall_statuses.remove(&pid);
                            self.save_config();
                        }
                        ProfileAction::RunSelfTest(pid) => {
                            self.trigger_self_test(&pid, &statuses);
                        }
                        ProfileAction::ApplyFirewall(pid) => {
                            self.trigger_firewall_apply(&pid);
                        }
                        ProfileAction::OpenInBrowser(url) => {
                            if let Err(e) = open_url_in_browser(&url) {
                                self.profiles_state.copied_toast = Some((
                                    format!("Gagal membuka browser: {}", e),
                                    Instant::now(),
                                ));
                            }
                        }
                    }
                }
            }
            ActiveTab::LiveMonitor => {
                if let Some(kick_id) = render_monitor_view(ui, &telemetry_snap) {
                    self.telemetry.kick_session(kick_id);
                }
            }
            ActiveTab::UsersAndFolders => {
                if let Some(act) = crate::ui::users_view::render_users_view(
                    ctx,
                    ui,
                    &mut self.users_state,
                    &self.config.users,
                ) {
                    match act {
                        crate::ui::users_view::UserAction::SaveUser {
                            mut user,
                            new_password,
                            is_new,
                        } => {
                            if let Some(pwd) = new_password {
                                match hash_password(&pwd) {
                                    Ok(h) => {
                                        user.password_hash = h;
                                        user.digest_ha1_enc = self
                                            .security
                                            .encrypt_digest_ha1(&user.username, &pwd)
                                            .ok();
                                    }
                                    Err(e) => {
                                        self.telemetry.log(
                                            LogLevel::Error,
                                            None,
                                            None,
                                            format!("Password hash failed: {}", e),
                                        );
                                        return;
                                    }
                                }
                            }
                            if is_new {
                                self.config.users.push(user);
                            } else if let Some(existing) =
                                self.config.users.iter_mut().find(|u| u.id == user.id)
                            {
                                *existing = user;
                            }
                            self.save_config();
                            self.telemetry.log(
                                LogLevel::Info,
                                None,
                                None,
                                "User configuration saved. Restart running profiles to apply mount/user changes.",
                            );
                        }
                        crate::ui::users_view::UserAction::DeleteUser(uid) => {
                            self.config.users.retain(|u| u.id != uid);
                            for p in &mut self.config.profiles {
                                p.allowed_users.retain(|id| id != &uid);
                            }
                            self.save_config();
                        }
                    }
                }
            }
            ActiveTab::FirewallAndNet => {
                if let Some(act) = render_network_view(
                    ui,
                    &mut self.network_state,
                    &self.interfaces,
                    &self.config.profiles,
                    &self.firewall_statuses,
                    self.firewall_busy,
                ) {
                    match act {
                        NetworkAction::RefreshInterfacesAndFirewall => {
                            self.refresh_network_and_firewall();
                        }
                        NetworkAction::AddSubnetToWhitelist(subnet) => {
                            if !self.config.security.allowed_cidrs.contains(&subnet) {
                                self.config.security.allowed_cidrs.push(subnet.clone());
                                self.security.update_config(self.config.security.clone());
                                self.save_config();
                                self.telemetry.log(
                                    LogLevel::Info,
                                    None,
                                    None,
                                    format!("Added subnet {} to IP Whitelist", subnet),
                                );
                            }
                        }
                        NetworkAction::ApplyFirewall(pid) => {
                            self.trigger_firewall_apply(&pid);
                        }
                        NetworkAction::RemoveFirewall(pid) => {
                            self.trigger_firewall_remove(&pid);
                        }
                        NetworkAction::RunSelfTest(pid) => {
                            self.active_tab = ActiveTab::Profiles;
                            self.trigger_self_test(&pid, &statuses);
                        }
                    }
                }
            }
            ActiveTab::SecurityIp => {
                if let Some(act) = render_security_view(
                    ui,
                    &mut self.security_state,
                    &mut self.config.security,
                    &banned_ips,
                ) {
                    match act {
                        SecurityAction::SaveSecurity(sec_cfg) => {
                            self.security.update_config(sec_cfg);
                            self.save_config();
                        }
                        SecurityAction::UnbanIp(ip) => {
                            self.security.unban_ip(ip);
                            self.telemetry.log(
                                LogLevel::Auth,
                                None,
                                Some(ip),
                                format!("Manually unbanned IP {}", ip),
                            );
                        }
                        SecurityAction::UnbanAll => {
                            self.security.unban_all();
                            self.telemetry.log(
                                LogLevel::Auth,
                                None,
                                None,
                                "Cleared all temporarily banned IPs",
                            );
                        }
                    }
                }
            }
            ActiveTab::ActivityLogs => {
                render_logs_view(ui, &mut self.logs_state, &self.telemetry);
            }
            ActiveTab::Settings => {
                if let Some(act) = render_settings_view(
                    ui,
                    &mut self.config.general,
                    &self.store.data_dir,
                    &self.store.config_path,
                    self.startup_status_msg.as_deref(),
                ) {
                    match act {
                        SettingsAction::SaveGeneral(_) => {
                            self.save_config();
                        }
                        SettingsAction::ToggleWindowsStartup(enable) => {
                            match set_windows_auto_start(enable) {
                                Ok(()) => {
                                    self.startup_status_msg = Some(if enable {
                                        "Berhasil didaftarkan di Windows Startup (--minimized).".into()
                                    } else {
                                        "Berhasil dihapus dari Windows Startup.".into()
                                    });
                                    self.save_config();
                                }
                                Err(e) => {
                                    self.config.general.auto_start_windows = !enable;
                                    self.startup_status_msg =
                                        Some(format!("Gagal mengatur Startup Registry: {}", e));
                                }
                            }
                        }
                    }
                }
            }
        });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        let _ = self.cmd_tx.send(BackendCommand::Shutdown);
    }
}

pub fn spawn_self_test_command(
    tx: mpsc::UnboundedSender<UiEvent>,
    profile: ServerProfile,
    users: Vec<UserAccount>,
    security_cfg: SecurityConfig,
    banned_count: usize,
    display_ip: String,
    is_running: bool,
) {
    tokio::spawn(async move {
        let report = run_profile_self_test(
            profile,
            users,
            security_cfg,
            banned_count,
            display_ip,
            is_running,
        )
        .await;
        let _ = tx.send(UiEvent::SelfTestCompleted(report));
    });
}
