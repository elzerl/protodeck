#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCommand {
    ShowWindow,
    StartAll,
    StopAll,
    CopyActiveUrl,
    Exit,
}

#[cfg(windows)]
pub struct SystemTrayManager {
    _tray: tray_icon::TrayIcon,
    show_id: tray_icon::menu::MenuId,
    start_all_id: tray_icon::menu::MenuId,
    stop_all_id: tray_icon::menu::MenuId,
    copy_url_id: tray_icon::menu::MenuId,
    exit_id: tray_icon::menu::MenuId,
}

#[cfg(windows)]
impl SystemTrayManager {
    pub fn try_new() -> Option<Self> {
        use tray_icon::menu::{Menu, MenuItem, PredefinedMenuItem};
        use tray_icon::{Icon, TrayIconBuilder};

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

        // Generate a crisp 32x32 cyan/slate icon programmatically (zero external image files needed!)
        let rgba = generate_tray_rgba(32);
        let icon = Icon::from_rgba(rgba, 32, 32).ok()?;

        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("ProtoDeck — Multi-Protocol File Server")
            .with_icon(icon)
            .build()
            .ok()?;

        Some(Self {
            _tray: tray,
            show_id: show_item.id().clone(),
            start_all_id: start_all_item.id().clone(),
            stop_all_id: stop_all_item.id().clone(),
            copy_url_id: copy_url_item.id().clone(),
            exit_id: exit_item.id().clone(),
        })
    }

    pub fn poll_command(&self) -> Option<TrayCommand> {
        use tray_icon::menu::MenuEvent;
        if let Ok(ev) = MenuEvent::receiver().try_recv() {
            if ev.id == self.show_id {
                return Some(TrayCommand::ShowWindow);
            } else if ev.id == self.start_all_id {
                return Some(TrayCommand::StartAll);
            } else if ev.id == self.stop_all_id {
                return Some(TrayCommand::StopAll);
            } else if ev.id == self.copy_url_id {
                return Some(TrayCommand::CopyActiveUrl);
            } else if ev.id == self.exit_id {
                return Some(TrayCommand::Exit);
            }
        }
        None
    }
}

#[cfg(not(windows))]
pub struct SystemTrayManager;

#[cfg(not(windows))]
impl SystemTrayManager {
    pub fn try_new() -> Option<Self> {
        None
    }

    pub fn poll_command(&self) -> Option<TrayCommand> {
        None
    }
}

#[allow(dead_code)]
fn generate_tray_rgba(size: u32) -> Vec<u8> {
    let mut buf = vec![0u8; (size * size * 4) as usize];
    for y in 0..size {
        for x in 0..size {
            let idx = ((y * size + x) * 4) as usize;
            let border = x < 2 || y < 2 || x >= size - 2 || y >= size - 2;
            let inner_p = (x >= 8 && x <= 12 && y >= 6 && y <= 25)
                || (y >= 6 && y <= 10 && x >= 8 && x <= 22)
                || (y >= 14 && y <= 17 && x >= 8 && x <= 22)
                || (x >= 19 && x <= 23 && y >= 6 && y <= 17);
            if inner_p {
                buf[idx] = 56;
                buf[idx + 1] = 189;
                buf[idx + 2] = 248;
                buf[idx + 3] = 255;
            } else if border {
                buf[idx] = 51;
                buf[idx + 1] = 65;
                buf[idx + 2] = 85;
                buf[idx + 3] = 255;
            } else {
                buf[idx] = 15;
                buf[idx + 1] = 23;
                buf[idx + 2] = 42;
                buf[idx + 3] = 255;
            }
        }
    }
    buf
}
