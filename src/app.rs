use eframe::egui;
use egui::RichText;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

use crate::config::models::{AppConfig, SecurityConfig, ServerProfile, UserAccount};
use crate::config::ConfigStore;
use crate::core::auth::{hash_password, verify_password, SecurityGuard};
use crate::core::manager::ProfileRunState;
use crate::core::telemetry::{LogLevel, TelemetryHub};
use crate::network::firewall::{
    apply_cross_gateway_firewall_rule, check_profile_firewall_rule, inspect_windows_auto_start,
    open_url_in_browser, remove_profile_firewall_rule, set_windows_auto_start, FirewallRuleStatus,
    WindowsStartupStatus,
};
use crate::network::interfaces::{
    discover_interfaces, primary_lan_ip, NetworkInterfaceInfo,
};
use crate::network::selftest::{run_profile_self_test, SelfTestReport};
use crate::network::updater::{
    check_github_update, download_and_stage_update, launch_windows_self_replace,
    UpdateCheckResult, CURRENT_VERSION,
};
use crate::ui::logs_view::{render_logs_view, LogsViewState};
use crate::ui::monitor_view::{render_monitor_view, MonitorAction};
use crate::ui::network_view::{render_network_view, NetworkAction, NetworkViewState};
use crate::ui::profiles_view::{render_profiles_view, ProfileAction, ProfilesViewState};
use crate::ui::security_view::{render_security_view, SecurityAction, SecurityViewState};
use crate::ui::settings_view::{
    render_settings_view, SettingsAction, SettingsViewState, UpdaterUiState,
};
use crate::ui::sidebar::render_sidebar;
use crate::ui::tray::{SystemTrayManager, TrayCommand};
use crate::ui::{
    apply_dark_theme, colors, glass_accent_button, glass_card, glass_small_button,
    paint_aurora_backdrop, paint_brand_emblem, status_dot_glow, version_tag, ActiveTab,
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
    CheckForUpdates,
    InstallUpdate(UpdateCheckResult),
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
    UpdateCheckFinished(Result<UpdateCheckResult, String>),
    UpdateDownloadProgress {
        downloaded: u64,
        total: Option<u64>,
    },
    UpdateReadyToSwap {
        latest_version: String,
        staged_path: PathBuf,
    },
    UpdateFailed(String),
    RefreshInterfaces,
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

    // Master password lock screen state
    is_locked: bool,
    lock_pw_input: String,
    lock_show_pw: bool,
    lock_error: Option<String>,
    lock_failed_attempts: u32,
    lock_cooldown_until: Option<Instant>,
    lock_focus_requested: bool,

    // GitHub updater state & toast notification
    updater_state: UpdaterUiState,
    manual_update_check: bool,
    update_toast: Option<(String, bool, Instant)>,

    profiles_state: ProfilesViewState,
    users_state: crate::ui::users_view::UsersViewState,
    network_state: NetworkViewState,
    security_state: SecurityViewState,
    logs_state: LogsViewState,
    settings_state: SettingsViewState,
    startup_status: WindowsStartupStatus,
    startup_status_msg: Option<String>,

    tray: Option<SystemTrayManager>,
    allow_close: Arc<AtomicBool>,
    start_hidden_pending: bool,
    reveal_window_pending: bool,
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
        telemetry.set_log_retention_minutes(config.general.log_retention_minutes);

        // Inspect & self-heal Windows Startup Registry entry on launch (fixes stale paths after move/install
        // or Windows 11 Task Manager StartupApproved blocks when user enabled Auto-Start).
        let mut startup_status = inspect_windows_auto_start();
        if startup_status.supported
            && config.general.auto_start_windows
            && (!startup_status.registered
                || !startup_status.path_matches_current_exe
                || startup_status.disabled_by_task_manager)
        {
            match set_windows_auto_start(true, config.general.start_minimized) {
                Ok(cmd) => {
                    telemetry.log(
                        LogLevel::Info,
                        None,
                        None,
                        format!("Synced Windows Startup registry entry: {}", cmd),
                    );
                }
                Err(err) => {
                    telemetry.log(
                        LogLevel::Warn,
                        None,
                        None,
                        format!("Failed to auto-sync Windows Startup registry: {}", err),
                    );
                }
            }
            startup_status = inspect_windows_auto_start();
        }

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

        // Trigger auto-start profiles immediately
        let auto_profiles: Vec<ServerProfile> = config
            .profiles
            .iter()
            .filter(|p| p.auto_start)
            .cloned()
            .collect();
        if !auto_profiles.is_empty() {
            let _ = cmd_tx.send(BackendCommand::StartAll {
                profiles: auto_profiles.clone(),
                users: config.users.clone(),
            });
        }

        // Spawn a background boot-readiness watcher (4s & 12s after launch):
        // At Windows logon second 0, Wi-Fi/LAN DHCP may not have acquired an IP yet, causing
        // display IP to show 127.0.0.1 or specific-IP profile binds to fail initially.
        {
            let delayed_cmd_tx = cmd_tx.clone();
            let delayed_status_rx = status_rx.clone();
            let delayed_ui_tx = ui_event_tx.clone();
            let delayed_ctx = cc.egui_ctx.clone();
            let delayed_profiles = auto_profiles;
            let delayed_users = config.users.clone();
            std::thread::spawn(move || {
                for wait_secs in [4u64, 8u64] {
                    std::thread::sleep(Duration::from_secs(wait_secs));
                    let _ = delayed_ui_tx.send(UiEvent::RefreshInterfaces);
                    if !delayed_profiles.is_empty() {
                        let current = delayed_status_rx.borrow().clone();
                        for p in &delayed_profiles {
                            let running = current
                                .get(&p.id)
                                .map(|s| s.is_running())
                                .unwrap_or(false);
                            if !running {
                                let _ = delayed_cmd_tx.send(BackendCommand::StartProfile {
                                    profile: p.clone(),
                                    users: delayed_users.clone(),
                                });
                            }
                        }
                    }
                    delayed_ctx.request_repaint();
                }
            });
        }

        let mut updater_state = UpdaterUiState::default();
        if config.general.auto_check_updates {
            updater_state.checking = true;
            let _ = cmd_tx.send(BackendCommand::CheckForUpdates);
        }

        let is_locked = config.general.master_password_enabled
            && config.general.master_password_hash.is_some();

        let allow_close = Arc::new(AtomicBool::new(false));
        let launch_hidden = start_minimized || config.general.start_minimized;

        // At Windows logon, explorer.exe's notification area may not be ready at second 0.
        // Retry briefly when launching hidden so the tray icon is never silently dropped.
        #[allow(unused_mut)]
        let mut tray = SystemTrayManager::try_new(
            cc.egui_ctx.clone(),
            allow_close.clone(),
            cmd_tx.clone(),
        );
        #[cfg(windows)]
        if tray.is_none() && launch_hidden {
            for _ in 0..12 {
                std::thread::sleep(Duration::from_millis(400));
                tray = SystemTrayManager::try_new(
                    cc.egui_ctx.clone(),
                    allow_close.clone(),
                    cmd_tx.clone(),
                );
                if tray.is_some() {
                    break;
                }
            }
        }
        if tray.is_none() && launch_hidden {
            telemetry.log(
                LogLevel::Warn,
                None,
                None,
                "System Tray belum siap saat Startup — menampilkan jendela utama agar aplikasi tetap mudah diakses.",
            );
        }

        let start_hidden_pending = launch_hidden && tray.is_some();
        let reveal_window_pending = cfg!(windows) && launch_hidden && tray.is_none();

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
            is_locked,
            lock_pw_input: String::new(),
            lock_show_pw: false,
            lock_error: None,
            lock_failed_attempts: 0,
            lock_cooldown_until: None,
            lock_focus_requested: is_locked,
            updater_state,
            manual_update_check: false,
            update_toast: None,
            profiles_state: ProfilesViewState::default(),
            users_state: crate::ui::users_view::UsersViewState::default(),
            network_state: NetworkViewState::default(),
            security_state: SecurityViewState::default(),
            logs_state: LogsViewState::default(),
            settings_state: SettingsViewState::default(),
            startup_status,
            startup_status_msg: None,
            tray,
            allow_close,
            start_hidden_pending,
            reveal_window_pending,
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

    fn trigger_check_updates(&mut self) {
        if self.updater_state.checking || self.updater_state.downloading {
            return;
        }
        self.manual_update_check = true;
        self.updater_state.checking = true;
        self.updater_state.is_error = false;
        self.updater_state.status_message = Some("Mengecek versi terbaru di GitHub...".to_string());
        let _ = self.cmd_tx.send(BackendCommand::CheckForUpdates);
    }

    fn trigger_install_update(&mut self, info: UpdateCheckResult) {
        if self.updater_state.downloading {
            return;
        }
        self.updater_state.downloading = true;
        self.updater_state.downloaded_bytes = 0;
        self.updater_state.total_bytes = None;
        self.updater_state.is_error = false;
        self.updater_state.status_message = Some(format!(
            "Mengunduh ProtoDeck v{} dari GitHub...",
            info.latest_version
        ));
        self.telemetry.log(
            LogLevel::Info,
            None,
            None,
            format!("Starting download for ProtoDeck v{}", info.latest_version),
        );
        let _ = self.cmd_tx.send(BackendCommand::InstallUpdate(info));
    }

    fn lock_app(&mut self) {
        if self.config.general.master_password_enabled
            && self.config.general.master_password_hash.is_some()
        {
            self.is_locked = true;
            self.lock_pw_input.clear();
            self.lock_error = None;
            self.lock_focus_requested = true;
        }
    }

    fn attempt_unlock(&mut self) {
        if let Some(until) = self.lock_cooldown_until {
            if Instant::now() < until {
                let rem = (until - Instant::now()).as_secs().max(1);
                self.lock_error = Some(format!("Terlalu banyak percobaan. Tunggu {} detik.", rem));
                return;
            }
            self.lock_cooldown_until = None;
        }

        let valid = self
            .config
            .general
            .master_password_hash
            .as_deref()
            .map(|h| verify_password(&self.lock_pw_input, h))
            .unwrap_or(true);

        if valid {
            self.is_locked = false;
            self.lock_pw_input.clear();
            self.lock_error = None;
            self.lock_failed_attempts = 0;
            self.lock_cooldown_until = None;
            self.telemetry.log(
                LogLevel::Auth,
                None,
                None,
                "ProtoDeck unlocked with Master Password",
            );
        } else {
            self.lock_failed_attempts += 1;
            self.lock_pw_input.clear();
            self.lock_focus_requested = true;
            if self.lock_failed_attempts >= 5 {
                self.lock_cooldown_until = Some(Instant::now() + Duration::from_secs(5));
                self.lock_failed_attempts = 0;
                self.lock_error =
                    Some("Password salah 5x. Silakan tunggu 5 detik sebelum mencoba lagi.".into());
            } else {
                self.lock_error = Some("Master Password salah. Silakan coba lagi.".into());
            }
            self.telemetry.log(
                LogLevel::Warn,
                None,
                None,
                "Failed Master Password unlock attempt",
            );
        }
    }

    fn render_lock_screen(
        &mut self,
        ctx: &egui::Context,
        statuses: &HashMap<String, ProfileRunState>,
    ) {
        let running_count = statuses.values().filter(|s| s.is_running()).count();

        // Clean full-viewport backdrop panel
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(egui::Color32::TRANSPARENT))
            .show(ctx, |_ui| {});

        let screen = ctx.screen_rect();
        let inner_w = 340.0_f32.min((screen.width() - 80.0).max(240.0));

        // Mathematically exact horizontal & vertical centering at any window size or DPI scale
        egui::Area::new(egui::Id::new("protodeck_lock_card"))
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .movable(false)
            .show(ctx, |ui| {
                glass_card(ui, None, |ui| {
                    ui.set_width(inner_w);
                    ui.set_max_width(inner_w);

                    ui.vertical_centered(|ui| {
                        ui.add_space(6.0);
                        paint_brand_emblem(ui, 42.0);
                        ui.add_space(10.0);
                        ui.label(
                            RichText::new("ProtoDeck Terkunci")
                                .color(colors::TEXT_PRIMARY)
                                .strong()
                                .size(19.0),
                        );
                        ui.add_space(2.0);
                        ui.label(
                            RichText::new("Masukkan Master Password untuk membuka aplikasi")
                                .color(colors::TEXT_MUTED)
                                .size(12.0),
                        );
                    });

                    ui.add_space(18.0);

                    let edit = ui.add_sized(
                        egui::vec2(inner_w, 34.0),
                        egui::TextEdit::singleline(&mut self.lock_pw_input)
                            .password(!self.lock_show_pw)
                            .hint_text("Master Password..."),
                    );
                    if self.lock_focus_requested {
                        edit.request_focus();
                        self.lock_focus_requested = false;
                    }
                    let pressed_enter =
                        (edit.lost_focus() || !self.lock_pw_input.is_empty())
                            && ui.input(|i| i.key_pressed(egui::Key::Enter));

                    ui.add_space(6.0);
                    ui.checkbox(&mut self.lock_show_pw, "Tampilkan password");

                    if let Some(err) = &self.lock_error {
                        ui.add_space(4.0);
                        ui.label(RichText::new(err).color(colors::STATUS_ERR).size(12.0));
                    }

                    ui.add_space(12.0);
                    let unlock_clicked = ui
                        .add_sized(
                            egui::vec2(inner_w, 36.0),
                            glass_accent_button("Buka Aplikasi", colors::ACCENT_CYAN),
                        )
                        .clicked();

                    if unlock_clicked || pressed_enter {
                        self.attempt_unlock();
                    }

                    ui.add_space(12.0);
                    ui.separator();
                    ui.add_space(6.0);
                    let mut exit_from_lock = false;
                    ui.horizontal(|ui| {
                        let status_text = if running_count > 0 {
                            format!("{} server aktif", running_count)
                        } else {
                            format!("ProtoDeck v{}", CURRENT_VERSION)
                        };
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
                            RichText::new(status_text)
                                .color(colors::TEXT_MUTED)
                                .size(11.5),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .add(glass_small_button("Exit App", Some(colors::STATUS_ERR)))
                                .clicked()
                            {
                                exit_from_lock = true;
                            }
                        });
                    });
                    if exit_from_lock {
                        self.initiate_exit(ctx);
                    }
                });
            });
    }

    fn initiate_exit(&mut self, ctx: &egui::Context) {
        self.allow_close.store(true, Ordering::SeqCst);
        if let Some(tray) = self.tray.as_mut() {
            tray.remove_icon();
        }
        self.tray = None;
        let _ = self.cmd_tx.send(BackendCommand::Shutdown);
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
    }

    fn drain_ui_events(
        &mut self,
        ctx: &egui::Context,
        statuses: &HashMap<String, ProfileRunState>,
    ) {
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
                UiEvent::UpdateCheckFinished(result) => {
                    self.updater_state.checking = false;
                    let was_manual = self.manual_update_check;
                    self.manual_update_check = false;
                    match result {
                        Ok(info) => {
                            let available = info.update_available;
                            let latest = info.latest_version.clone();
                            let checked_at = info.checked_at.clone();
                            self.updater_state.is_error = false;
                            self.updater_state.last_result = Some(info.clone());
                            if available {
                                let msg = format!(
                                    "Versi baru v{} tersedia di GitHub (dicek {}).",
                                    latest, checked_at
                                );
                                self.updater_state.status_message = Some(msg.clone());
                                self.update_toast = Some((msg, false, Instant::now()));
                                self.telemetry.log(
                                    LogLevel::Info,
                                    None,
                                    None,
                                    format!("GitHub update available: v{}", latest),
                                );
                                if self.config.general.auto_install_updates {
                                    self.trigger_install_update(info);
                                }
                            } else {
                                let msg = format!(
                                    "ProtoDeck sudah versi terbaru (v{}).",
                                    CURRENT_VERSION
                                );
                                self.updater_state.status_message = Some(format!(
                                    "ProtoDeck sudah versi terbaru v{} (dicek {}).",
                                    CURRENT_VERSION, checked_at
                                ));
                                if was_manual {
                                    self.update_toast = Some((msg, false, Instant::now()));
                                }
                            }
                        }
                        Err(err) => {
                            let msg = format!("Gagal cek update: {}", err);
                            self.updater_state.is_error = true;
                            self.updater_state.status_message = Some(msg.clone());
                            if was_manual {
                                self.update_toast = Some((msg, true, Instant::now()));
                            }
                        }
                    }
                }
                UiEvent::UpdateDownloadProgress { downloaded, total } => {
                    self.updater_state.downloaded_bytes = downloaded;
                    self.updater_state.total_bytes = total;
                }
                UiEvent::UpdateReadyToSwap {
                    latest_version,
                    staged_path,
                } => {
                    self.updater_state.downloading = false;
                    match launch_windows_self_replace(&staged_path, &latest_version) {
                        Ok(()) => {
                            self.updater_state.is_error = false;
                            self.updater_state.status_message = Some(format!(
                                "Update v{} terverifikasi. Memulai ulang ProtoDeck...",
                                latest_version
                            ));
                            self.telemetry.log(
                                LogLevel::Info,
                                None,
                                None,
                                format!("Applying ProtoDeck v{} update and restarting", latest_version),
                            );
                            self.initiate_exit(ctx);
                        }
                        Err(err) => {
                            self.updater_state.is_error = true;
                            self.updater_state.status_message = Some(err.to_string());
                        }
                    }
                }
                UiEvent::UpdateFailed(err) => {
                    self.updater_state.downloading = false;
                    self.updater_state.is_error = true;
                    let msg = format!("Update gagal: {}", err);
                    self.updater_state.status_message = Some(msg.clone());
                    self.update_toast = Some((msg, true, Instant::now()));
                    self.telemetry.log(
                        LogLevel::Error,
                        None,
                        None,
                        format!("GitHub auto-update failed: {}", err),
                    );
                }
                UiEvent::RefreshInterfaces => {
                    self.refresh_network_and_firewall();
                }
            }
        }
    }

    fn handle_tray_events(&mut self, ctx: &egui::Context, statuses: &HashMap<String, ProfileRunState>) {
        let mut pending = Vec::new();
        if let Some(tray) = &self.tray {
            while let Some(cmd) = tray.poll_command() {
                pending.push(cmd);
            }
        }
        for cmd in pending {
            match cmd {
                TrayCommand::ShowWindow => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                    if self.is_locked {
                        self.lock_focus_requested = true;
                    }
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
                    self.initiate_exit(ctx);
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
        } else if self.reveal_window_pending {
            self.reveal_window_pending = false;
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        }

        // Intercept window close (X) for Minimize-to-Tray on Windows
        if ctx.input(|i| i.viewport().close_requested()) {
            let allow_now = self.allow_close.load(Ordering::SeqCst);
            if self.config.general.minimize_to_tray && !allow_now && self.tray.is_some() {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            } else {
                if let Some(tray) = self.tray.as_mut() {
                    tray.remove_icon();
                }
                self.tray = None;
                let _ = self.cmd_tx.send(BackendCommand::Shutdown);
            }
        }

        let statuses = self.status_rx.borrow().clone();
        self.drain_ui_events(ctx, &statuses);
        self.handle_tray_events(ctx, &statuses);

        let telemetry_snap = self.telemetry.snapshot();
        let banned_ips = self.security.list_banned();

        // Keep live telemetry & tray polling crisp (4 Hz)
        if self.last_repaint.elapsed() >= Duration::from_millis(250) {
            self.last_repaint = Instant::now();
        }
        ctx.request_repaint_after(Duration::from_millis(250));

        // Clean solid neutral canvas behind glass surfaces
        paint_aurora_backdrop(ctx);

        // If Master Password lock is active, show only the minimal glass lock screen
        if self.is_locked {
            self.render_lock_screen(ctx, &statuses);
            return;
        }

        // 1. TOP BAR (Minimalist Frosted Header)
        egui::TopBottomPanel::top("top_bar")
            .exact_height(46.0)
            .frame(
                egui::Frame::new()
                    .fill(colors::GLASS_TOPBAR)
                    .inner_margin(egui::Margin::symmetric(14, 6))
                    .stroke(egui::Stroke::new(1.0_f32, colors::DIVIDER)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    paint_brand_emblem(ui, 22.0);
                    ui.add_space(2.0);
                    ui.label(
                        RichText::new("ProtoDeck")
                            .color(colors::TEXT_PRIMARY)
                            .strong()
                            .size(15.5),
                    );
                    version_tag(ui, &format!("v{}", CURRENT_VERSION));

                    ui.separator();

                    ui.label(RichText::new("IP").color(colors::TEXT_MUTED).size(11.5));
                    egui::ComboBox::from_id_salt("active_ip_selector")
                        .width(142.0)
                        .selected_text(
                            RichText::new(&self.selected_display_ip)
                                .monospace()
                                .color(colors::ACCENT_CYAN)
                                .size(12.5),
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
                                    self.config.general.preferred_display_ip = Some(ip_str);
                                    self.save_config();
                                }
                            }
                        });

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if self.config.general.master_password_enabled
                            && self.config.general.master_password_hash.is_some()
                            && ui.add(glass_small_button("Kunci", None)).clicked()
                        {
                            self.lock_app();
                        }

                        // Compact GitHub update control
                        let pending_update = self
                            .updater_state
                            .last_result
                            .as_ref()
                            .filter(|r| r.update_available)
                            .cloned();
                        if self.updater_state.downloading {
                            let pct = self
                                .updater_state
                                .total_bytes
                                .filter(|&t| t > 0)
                                .map(|t| (self.updater_state.downloaded_bytes * 100 / t).min(100))
                                .unwrap_or(0);
                            version_tag(ui, &format!("Mengunduh {}%", pct));
                        } else if let Some(info) = pending_update {
                            if ui
                                .add(glass_small_button(
                                    &format!("Update v{}", info.latest_version),
                                    Some(colors::STATUS_ON),
                                ))
                                .clicked()
                            {
                                self.trigger_install_update(info);
                            }
                        } else if ui
                            .add_enabled(
                                !self.updater_state.checking,
                                glass_small_button(
                                    if self.updater_state.checking {
                                        "Mengecek..."
                                    } else {
                                        "Cek Update"
                                    },
                                    None,
                                ),
                            )
                            .clicked()
                        {
                            self.trigger_check_updates();
                        }

                        ui.separator();

                        if ui
                            .add(glass_small_button("Stop All", Some(colors::STATUS_ERR)))
                            .clicked()
                        {
                            let _ = self.cmd_tx.send(BackendCommand::StopAll);
                        }
                        if ui
                            .add(glass_small_button("Start All", Some(colors::STATUS_ON)))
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

        // Floating frosted notification toast for update checks (auto-hides after 5s)
        let mut dismiss_toast = false;
        let mut trigger_update_from_toast: Option<UpdateCheckResult> = None;
        if let Some((msg, is_err, ts)) = &self.update_toast {
            if ts.elapsed() > Duration::from_secs(5) {
                dismiss_toast = true;
            } else {
                let accent = if *is_err {
                    colors::STATUS_ERR
                } else {
                    colors::STATUS_ON
                };
                let pending = self
                    .updater_state
                    .last_result
                    .as_ref()
                    .filter(|r| r.update_available)
                    .cloned();
                egui::Area::new(egui::Id::new("protodeck_update_toast"))
                    .anchor(egui::Align2::RIGHT_TOP, egui::vec2(-16.0, 54.0))
                    .order(egui::Order::Foreground)
                    .show(ctx, |ui| {
                        glass_card(ui, Some(accent), |ui| {
                            ui.horizontal(|ui| {
                                status_dot_glow(ui, accent, true);
                                ui.label(
                                    RichText::new(msg)
                                        .color(colors::TEXT_PRIMARY)
                                        .size(12.5),
                                );
                                if let Some(info) = pending {
                                    if ui
                                        .add(glass_small_button("Update", Some(colors::STATUS_ON)))
                                        .clicked()
                                    {
                                        trigger_update_from_toast = Some(info);
                                        dismiss_toast = true;
                                    }
                                }
                                if ui.add(glass_small_button("×", None)).clicked() {
                                    dismiss_toast = true;
                                }
                            });
                        });
                    });
            }
        }
        if dismiss_toast {
            self.update_toast = None;
        }
        if let Some(info) = trigger_update_from_toast {
            self.trigger_install_update(info);
        }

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
        let mut exit_from_sidebar = false;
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
                exit_from_sidebar = render_sidebar(
                    ui,
                    &mut self.active_tab,
                    &self.config.profiles,
                    &statuses,
                    telemetry_snap.active_connections,
                    banned_ips.len(),
                    self.config.general.minimize_to_tray,
                );
            });
        if exit_from_sidebar {
            self.initiate_exit(ctx);
            return;
        }

        // 4. MAIN WORKSPACE (Transparent over Clean Canvas)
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
                if let Some(act) = render_monitor_view(ui, &telemetry_snap) {
                    match act {
                        MonitorAction::KickSession(kick_id) => {
                            self.telemetry.kick_session(kick_id);
                        }
                        MonitorAction::KickAll => {
                            self.telemetry.kick_all_sessions();
                        }
                        MonitorAction::ClearRecent => {
                            self.telemetry.clear_recent_clients();
                        }
                    }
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
                if let Some(new_mins) = render_logs_view(
                    ui,
                    &mut self.logs_state,
                    &self.telemetry,
                    &mut self.config.general.log_retention_minutes,
                ) {
                    self.telemetry.set_log_retention_minutes(new_mins);
                    self.save_config();
                }
            }
            ActiveTab::Settings => {
                if let Some(act) = render_settings_view(
                    ui,
                    &mut self.settings_state,
                    &mut self.config.general,
                    &self.updater_state,
                    &self.startup_status,
                    &self.store.data_dir,
                    &self.store.config_path,
                    self.startup_status_msg.as_deref(),
                ) {
                    match act {
                        SettingsAction::SaveGeneral(_) => {
                            self.save_config();
                            if self.config.general.auto_start_windows {
                                if let Ok(cmd) = set_windows_auto_start(
                                    true,
                                    self.config.general.start_minimized,
                                ) {
                                    self.startup_status = inspect_windows_auto_start();
                                    self.startup_status_msg = Some(format!(
                                        "Startup Registry disinkronkan: {}",
                                        cmd
                                    ));
                                }
                            }
                        }
                        SettingsAction::ToggleWindowsStartup(enable) => {
                            match set_windows_auto_start(
                                enable,
                                self.config.general.start_minimized,
                            ) {
                                Ok(cmd) => {
                                    self.startup_status = inspect_windows_auto_start();
                                    self.startup_status_msg = Some(if enable {
                                        format!("Berhasil didaftarkan di Windows Startup: {}", cmd)
                                    } else {
                                        "Berhasil dihapus dari Windows Startup.".into()
                                    });
                                    self.save_config();
                                }
                                Err(e) => {
                                    self.config.general.auto_start_windows = !enable;
                                    self.startup_status = inspect_windows_auto_start();
                                    self.startup_status_msg =
                                        Some(format!("Gagal mengatur Startup Registry: {}", e));
                                }
                            }
                        }
                        SettingsAction::SyncWindowsStartup => {
                            match set_windows_auto_start(
                                self.config.general.auto_start_windows,
                                self.config.general.start_minimized,
                            ) {
                                Ok(cmd) => {
                                    self.startup_status = inspect_windows_auto_start();
                                    self.startup_status_msg = Some(if self.config.general.auto_start_windows {
                                        format!(
                                            "Windows Startup & StartupApproved berhasil disinkronkan: {}",
                                            cmd
                                        )
                                    } else {
                                        "Entri Windows Startup dibersihkan sesuai pengaturan (Nonaktif).".into()
                                    });
                                    self.save_config();
                                }
                                Err(e) => {
                                    self.startup_status = inspect_windows_auto_start();
                                    self.startup_status_msg =
                                        Some(format!("Gagal menyinkronkan Startup Registry: {}", e));
                                }
                            }
                        }
                        SettingsAction::EnableMasterPassword { new_password } => {
                            match hash_password(&new_password) {
                                Ok(hash) => {
                                    self.config.general.master_password_hash = Some(hash);
                                    self.config.general.master_password_enabled = true;
                                    self.save_config();
                                    self.settings_state.new_master_pw.clear();
                                    self.settings_state.confirm_master_pw.clear();
                                    self.settings_state.master_pw_msg = Some((
                                        "Master Password aktif! Aplikasi akan terkunci saat dibuka ulang atau saat klik Kunci.".into(),
                                        false,
                                    ));
                                    self.telemetry.log(
                                        LogLevel::Auth,
                                        None,
                                        None,
                                        "Master Password enabled",
                                    );
                                }
                                Err(e) => {
                                    self.settings_state.master_pw_msg =
                                        Some((format!("Gagal menyimpan hash: {}", e), true));
                                }
                            }
                        }
                        SettingsAction::ChangeMasterPassword {
                            current_password,
                            new_password,
                        } => {
                            let ok_current = self
                                .config
                                .general
                                .master_password_hash
                                .as_deref()
                                .map(|h| verify_password(&current_password, h))
                                .unwrap_or(false);
                            if !ok_current {
                                self.settings_state.master_pw_msg =
                                    Some(("Password saat ini salah.".into(), true));
                            } else {
                                match hash_password(&new_password) {
                                    Ok(hash) => {
                                        self.config.general.master_password_hash = Some(hash);
                                        self.save_config();
                                        self.settings_state.current_master_pw.clear();
                                        self.settings_state.new_master_pw.clear();
                                        self.settings_state.confirm_master_pw.clear();
                                        self.settings_state.master_pw_msg = Some((
                                            "Master Password berhasil diperbarui.".into(),
                                            false,
                                        ));
                                        self.telemetry.log(
                                            LogLevel::Auth,
                                            None,
                                            None,
                                            "Master Password changed",
                                        );
                                    }
                                    Err(e) => {
                                        self.settings_state.master_pw_msg =
                                            Some((format!("Gagal menyimpan hash: {}", e), true));
                                    }
                                }
                            }
                        }
                        SettingsAction::DisableMasterPassword { current_password } => {
                            let ok_current = self
                                .config
                                .general
                                .master_password_hash
                                .as_deref()
                                .map(|h| verify_password(&current_password, h))
                                .unwrap_or(false);
                            if !ok_current {
                                self.settings_state.master_pw_msg =
                                    Some(("Password saat ini salah.".into(), true));
                            } else {
                                self.config.general.master_password_enabled = false;
                                self.config.general.master_password_hash = None;
                                self.save_config();
                                self.settings_state.current_master_pw.clear();
                                self.settings_state.new_master_pw.clear();
                                self.settings_state.confirm_master_pw.clear();
                                self.settings_state.master_pw_msg = Some((
                                    "Master Password telah dinonaktifkan.".into(),
                                    false,
                                ));
                                self.telemetry.log(
                                    LogLevel::Auth,
                                    None,
                                    None,
                                    "Master Password disabled",
                                );
                            }
                        }
                        SettingsAction::LockNow => {
                            self.lock_app();
                        }
                        SettingsAction::CheckForUpdates => {
                            self.trigger_check_updates();
                        }
                        SettingsAction::InstallUpdateNow => {
                            if let Some(info) = self.updater_state.last_result.clone() {
                                self.trigger_install_update(info);
                            }
                        }
                        SettingsAction::OpenGithubRepo(url) => {
                            let _ = open_url_in_browser(&url);
                        }
                    }
                }
            }
        });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if let Some(tray) = self.tray.as_mut() {
            tray.remove_icon();
        }
        self.tray = None;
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

pub fn spawn_check_updates_command(tx: mpsc::UnboundedSender<UiEvent>) {
    tokio::spawn(async move {
        let res = check_github_update().await.map_err(|e| e.to_string());
        let _ = tx.send(UiEvent::UpdateCheckFinished(res));
    });
}

pub fn spawn_install_update_command(
    tx: mpsc::UnboundedSender<UiEvent>,
    info: UpdateCheckResult,
) {
    tokio::spawn(async move {
        let tx_prog = tx.clone();
        let latest = info.latest_version.clone();
        let mut last_sent = Instant::now() - Duration::from_secs(1);
        match download_and_stage_update(&info, move |downloaded, total| {
            if last_sent.elapsed() >= Duration::from_millis(120)
                || total.map(|t| downloaded >= t).unwrap_or(false)
            {
                last_sent = Instant::now();
                let _ = tx_prog.send(UiEvent::UpdateDownloadProgress { downloaded, total });
            }
        })
        .await
        {
            Ok(staged_path) => {
                let _ = tx.send(UiEvent::UpdateReadyToSwap {
                    latest_version: latest,
                    staged_path,
                });
            }
            Err(err) => {
                let _ = tx.send(UiEvent::UpdateFailed(err.to_string()));
            }
        }
    });
}
