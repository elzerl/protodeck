#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use anyhow::Result;
use protodeck::app::{BackendCommand, ProtoDeckApp};
use protodeck::config::ConfigStore;
use protodeck::core::auth::SecurityGuard;
use protodeck::core::manager::ServerManager;
use protodeck::core::telemetry::{LogLevel, TelemetryHub};
use tokio::sync::mpsc;

fn main() -> Result<()> {
    // Prevent duplicate background instances and duplicate Windows System Tray icons.
    // If ProtoDeck is already running (even hidden in the tray), bring it to the front and exit.
    let _single_instance = match protodeck::ui::tray::SingleInstanceGuard::acquire() {
        Some(guard) => guard,
        None => return Ok(()),
    };

    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();

    let start_minimized = std::env::args().any(|a| a == "--minimized");

    let store = ConfigStore::default_store()?;
    let config = store.load_or_init()?;
    let security = SecurityGuard::new(config.security.clone(), store.crypto.clone());
    let telemetry = TelemetryHub::new();

    telemetry.log(
        LogLevel::Info,
        None,
        None,
        format!(
            "ProtoDeck v1.0.8 initialized (data dir: {})",
            store.data_dir.display()
        ),
    );

    // Spawn decoupled Tokio runtime on dedicated background thread pool
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("protodeck-net")
        .build()?;

    let manager = ServerManager::new(security.clone(), telemetry.clone(), store.data_dir.clone());
    let status_rx = manager.subscribe_status();
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<BackendCommand>();
    let (ui_event_tx, ui_event_rx) = mpsc::unbounded_channel();

    let manager_bg = manager.clone();
    let ui_event_tx_bg = ui_event_tx.clone();
    rt.spawn(async move {
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                BackendCommand::StartProfile { profile, users } => {
                    let _ = manager_bg.start_profile(profile, users).await;
                }
                BackendCommand::StopProfile { profile_id } => {
                    manager_bg.stop_profile(&profile_id).await;
                }
                BackendCommand::StartAll { profiles, users } => {
                    manager_bg.start_all(profiles, users).await;
                }
                BackendCommand::StopAll => {
                    manager_bg.stop_all().await;
                }
                BackendCommand::RunSelfTest {
                    profile,
                    users,
                    security_cfg,
                    banned_count,
                    display_ip,
                    is_running,
                } => {
                    protodeck::app::spawn_self_test_command(
                        ui_event_tx_bg.clone(),
                        profile,
                        users,
                        security_cfg,
                        banned_count,
                        display_ip,
                        is_running,
                    );
                }
                BackendCommand::CheckForUpdates => {
                    protodeck::app::spawn_check_updates_command(ui_event_tx_bg.clone());
                }
                BackendCommand::InstallUpdate(info) => {
                    protodeck::app::spawn_install_update_command(ui_event_tx_bg.clone(), info);
                }
                BackendCommand::Shutdown => {
                    manager_bg.stop_all().await;
                    break;
                }
            }
        }
    });

    // When started via Windows Startup (--minimized) or start_minimized=true, create the window hidden
    // on Windows so it never flashes at logon; ProtoDeckApp will reveal it if System Tray init fails.
    let launch_hidden = cfg!(windows) && (start_minimized || config.general.start_minimized);

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("ProtoDeck v1.0.8 — Multi-Protocol File Server")
            .with_inner_size([1100.0, 690.0])
            .with_min_inner_size([860.0, 540.0])
            .with_visible(!launch_hidden)
            .with_icon(std::sync::Arc::new(protodeck::ui::icon::window_icon_data())),
        centered: true,
        persist_window: false,
        ..Default::default()
    };

    let ui_result = eframe::run_native(
        "ProtoDeck",
        native_options,
        Box::new(move |cc| {
            Ok(Box::new(ProtoDeckApp::new(
                cc,
                store,
                config,
                security,
                telemetry,
                cmd_tx,
                status_rx,
                ui_event_tx,
                ui_event_rx,
                start_minimized,
            )))
        }),
    );

    // Ensure graceful shutdown of all active server instances before exiting process
    rt.block_on(manager.stop_all());
    rt.shutdown_timeout(std::time::Duration::from_secs(3));

    if let Err(err) = ui_result {
        anyhow::bail!("ProtoDeck GUI exited with error: {}", err);
    }
    Ok(())
}
