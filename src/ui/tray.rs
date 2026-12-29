use std::sync::atomic::AtomicBool;
#[cfg(windows)]
use std::sync::atomic::Ordering;
#[cfg(windows)]
use std::sync::mpsc;
use std::sync::Arc;

use crate::app::BackendCommand;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCommand {
    ShowWindow,
    StartAll,
    StopAll,
    CopyActiveUrl,
    Exit,
}

/// Ensures only one ProtoDeck process runs at a time on Windows.
/// If another instance is already running (including hidden in the System Tray),
/// brings its window to the front and returns `None` so the duplicate exits immediately.
#[cfg(windows)]
pub struct SingleInstanceGuard {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl SingleInstanceGuard {
    pub fn acquire() -> Option<Self> {
        use std::ptr;
        use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
        use windows_sys::Win32::System::Threading::CreateMutexW;

        let name: Vec<u16> = "Local\\ProtoDeck_SingleInstance_Mutex_v1\0"
            .encode_utf16()
            .collect();
        // SAFETY: Valid null-terminated UTF-16 mutex name; return handle is checked for null.
        let handle = unsafe { CreateMutexW(ptr::null(), 0, name.as_ptr()) };
        if handle.is_null() {
            // If mutex creation unexpectedly fails, allow app to run rather than blocking startup.
            return Some(Self { handle });
        }
        // SAFETY: Immediately inspects last Win32 error after CreateMutexW.
        let last_err = unsafe { GetLastError() };
        if last_err == ERROR_ALREADY_EXISTS {
            focus_protodeck_window_win32(None);
            // SAFETY: Close duplicate mutex handle before exiting.
            unsafe {
                CloseHandle(handle);
            }
            return None;
        }
        Some(Self { handle })
    }
}

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: Valid handle owned exclusively by this guard.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(not(windows))]
pub struct SingleInstanceGuard;

#[cfg(not(windows))]
impl SingleInstanceGuard {
    pub fn acquire() -> Option<Self> {
        Some(Self)
    }
}

#[cfg(windows)]
struct FindWindowCtx {
    target_pid: Option<u32>,
    found: windows_sys::Win32::Foundation::HWND,
}

#[cfg(windows)]
unsafe extern "system" fn enum_protodeck_window_cb(
    hwnd: windows_sys::Win32::Foundation::HWND,
    lparam: windows_sys::Win32::Foundation::LPARAM,
) -> windows_sys::Win32::Foundation::BOOL {
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetWindowTextW, GetWindowThreadProcessId};

    let ctx = &mut *(lparam as *mut FindWindowCtx);
    if let Some(pid) = ctx.target_pid {
        let mut win_pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut win_pid);
        if win_pid != pid {
            return 1; // continue
        }
    }

    let mut buf = [0u16; 128];
    let len = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
    if len > 0 {
        let title = String::from_utf16_lossy(&buf[..len as usize]);
        if title.starts_with("ProtoDeck") {
            ctx.found = hwnd;
            return 0; // stop
        }
    }
    1 // continue
}

#[cfg(windows)]
fn find_protodeck_window_win32(target_pid: Option<u32>) -> Option<windows_sys::Win32::Foundation::HWND> {
    use std::ptr;
    use windows_sys::Win32::UI::WindowsAndMessaging::EnumWindows;

    let mut ctx = FindWindowCtx {
        target_pid,
        found: ptr::null_mut(),
    };
    // SAFETY: EnumWindows invokes callback synchronously with valid pointer to stack ctx.
    unsafe {
        EnumWindows(
            Some(enum_protodeck_window_cb),
            (&mut ctx as *mut FindWindowCtx) as windows_sys::Win32::Foundation::LPARAM,
        );
    }
    if ctx.found.is_null() {
        None
    } else {
        Some(ctx.found)
    }
}

/// Restores & focuses the ProtoDeck Win32 window directly (even when hidden in System Tray
/// and eframe's update loop is asleep).
#[cfg(windows)]
pub fn focus_protodeck_window_win32(target_pid: Option<u32>) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
    };
    if let Some(hwnd) = find_protodeck_window_win32(target_pid) {
        // SAFETY: Valid top-level window handle belonging to ProtoDeck.
        unsafe {
            ShowWindow(hwnd, SW_SHOW);
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
    }
}

/// Posts WM_CLOSE directly to our own ProtoDeck Win32 window so eframe exits immediately
/// even while the window is hidden in the System Tray.
#[cfg(windows)]
pub fn post_close_own_window_win32() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_CLOSE};
    if let Some(hwnd) = find_protodeck_window_win32(Some(std::process::id())) {
        // SAFETY: Posting WM_CLOSE to our own top-level window is asynchronous and thread-safe.
        unsafe {
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
    }
}

#[cfg(windows)]
pub struct SystemTrayManager {
    tray: Option<tray_icon::TrayIcon>,
    rx: mpsc::Receiver<TrayCommand>,
}

#[cfg(windows)]
impl SystemTrayManager {
    pub fn try_new(
        egui_ctx: egui::Context,
        allow_close: Arc<AtomicBool>,
        backend_cmd_tx: tokio::sync::mpsc::UnboundedSender<BackendCommand>,
    ) -> Option<Self> {
        use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
        use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

        let menu = Menu::new();
        let show_item = MenuItem::new("Show ProtoDeck", true, None);
        let start_all_item = MenuItem::new("Start All Servers", true, None);
        let stop_all_item = MenuItem::new("Stop All Servers", true, None);
        let copy_url_item = MenuItem::new("Copy Active URL", true, None);
        let exit_item = MenuItem::new("Exit ProtoDeck", true, None);

        let _ = menu.append_items(&[
            &show_item,
            &PredefinedMenuItem::separator(),
            &start_all_item,
            &stop_all_item,
            &copy_url_item,
            &PredefinedMenuItem::separator(),
            &exit_item,
        ]);

        let rgba = crate::ui::icon::render_app_icon_rgba(32);
        let icon = Icon::from_rgba(rgba, 32, 32).ok()?;

        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("ProtoDeck — Klik untuk buka, klik kanan untuk menu")
            .with_icon(icon)
            .build()
            .ok()?;

        let (tx, rx) = mpsc::channel::<TrayCommand>();

        // Left-click or double-click on the tray icon restores the window immediately
        let tx_icon = tx.clone();
        let ctx_icon = egui_ctx.clone();
        TrayIconEvent::set_event_handler(Some(move |ev: TrayIconEvent| {
            let should_show = matches!(
                ev,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                }
            );
            if should_show {
                let _ = tx_icon.send(TrayCommand::ShowWindow);
                focus_protodeck_window_win32(Some(std::process::id()));
                ctx_icon.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                ctx_icon.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                ctx_icon.send_viewport_cmd(egui::ViewportCommand::Focus);
                ctx_icon.request_repaint();
            }
        }));

        // Context menu clicks execute immediately even when the eframe window is hidden
        let show_id = show_item.id().clone();
        let start_all_id = start_all_item.id().clone();
        let stop_all_id = stop_all_item.id().clone();
        let copy_url_id = copy_url_item.id().clone();
        let exit_id = exit_item.id().clone();

        let tx_menu = tx;
        let ctx_menu = egui_ctx;
        MenuEvent::set_event_handler(Some(move |ev: MenuEvent| {
            if ev.id == show_id {
                let _ = tx_menu.send(TrayCommand::ShowWindow);
                focus_protodeck_window_win32(Some(std::process::id()));
                ctx_menu.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                ctx_menu.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                ctx_menu.send_viewport_cmd(egui::ViewportCommand::Focus);
                ctx_menu.request_repaint();
            } else if ev.id == start_all_id {
                let _ = tx_menu.send(TrayCommand::StartAll);
                ctx_menu.request_repaint();
            } else if ev.id == stop_all_id {
                let _ = backend_cmd_tx.send(BackendCommand::StopAll);
                let _ = tx_menu.send(TrayCommand::StopAll);
                ctx_menu.request_repaint();
            } else if ev.id == copy_url_id {
                let _ = tx_menu.send(TrayCommand::CopyActiveUrl);
                ctx_menu.request_repaint();
            } else if ev.id == exit_id {
                allow_close.store(true, Ordering::SeqCst);
                let _ = backend_cmd_tx.send(BackendCommand::Shutdown);
                let _ = tx_menu.send(TrayCommand::Exit);
                ctx_menu.send_viewport_cmd(egui::ViewportCommand::Close);
                ctx_menu.request_repaint();
                post_close_own_window_win32();
            }
        }));

        Some(Self {
            tray: Some(tray),
            rx,
        })
    }

    pub fn poll_command(&self) -> Option<TrayCommand> {
        self.rx.try_recv().ok()
    }

    /// Explicitly hides and deletes the Windows System Tray icon before process exit
    /// so no ghost icons linger in the notification area.
    pub fn remove_icon(&mut self) {
        if let Some(tray) = self.tray.take() {
            let _ = tray.set_visible(false);
            drop(tray);
        }
    }
}

#[cfg(windows)]
impl Drop for SystemTrayManager {
    fn drop(&mut self) {
        self.remove_icon();
    }
}

#[cfg(not(windows))]
pub struct SystemTrayManager;

#[cfg(not(windows))]
impl SystemTrayManager {
    pub fn try_new(
        _egui_ctx: egui::Context,
        _allow_close: Arc<AtomicBool>,
        _backend_cmd_tx: tokio::sync::mpsc::UnboundedSender<BackendCommand>,
    ) -> Option<Self> {
        None
    }

    pub fn poll_command(&self) -> Option<TrayCommand> {
        None
    }

    pub fn remove_icon(&mut self) {}
}
