use egui::{Color32, RichText};
use uuid::Uuid;

use crate::config::models::{MountPermission, UserAccount, VirtualMount};
use crate::ui::{
    colors, glass_accent_button, glass_card, glass_small_button, glass_subpanel, pill_badge,
    section_header, status_dot_glow,
};

pub enum UserAction {
    SaveUser {
        user: UserAccount,
        new_password: Option<String>,
        is_new: bool,
    },
    DeleteUser(String),
}

#[derive(Default)]
pub struct UsersViewState {
    pub editor: Option<UserEditorModal>,
}

pub struct UserEditorModal {
    pub is_new: bool,
    pub draft: UserAccount,
    pub new_password: String,
    pub new_ssh_key_input: String,
    pub new_mount_vpath: String,
    pub new_mount_host: String,
    pub new_mount_perm: MountPermission,
    pub error_msg: Option<String>,
}

impl UserEditorModal {
    pub fn new_user() -> Self {
        let mut draft = UserAccount::default();
        draft.id = format!("u_{}", &Uuid::new_v4().simple().to_string()[..8]);
        Self {
            is_new: true,
            draft,
            new_password: String::new(),
            new_ssh_key_input: String::new(),
            new_mount_vpath: "/inbox".to_string(),
            new_mount_host: String::new(),
            new_mount_perm: MountPermission::ReadWrite,
            error_msg: None,
        }
    }

    pub fn edit_user(user: &UserAccount) -> Self {
        Self {
            is_new: false,
            draft: user.clone(),
            new_password: String::new(),
            new_ssh_key_input: String::new(),
            new_mount_vpath: "/share".to_string(),
            new_mount_host: String::new(),
            new_mount_perm: MountPermission::ReadWrite,
            error_msg: None,
        }
    }
}

pub fn render_users_view(
    ctx: &egui::Context,
    ui: &mut egui::Ui,
    state: &mut UsersViewState,
    users: &[UserAccount],
) -> Option<UserAction> {
    let mut action: Option<UserAction> = None;

    ui.horizontal(|ui| {
        section_header(
            ui,
            "Users & Virtual Folders (ACL)",
            Some("Petakan folder lokal ke jalur virtual (chroot/jail) dengan izin Read-Only, Upload-Only, atau Read-Write"),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .add(glass_accent_button("+ User Baru", colors::ACCENT_CYAN))
                .clicked()
            {
                state.editor = Some(UserEditorModal::new_user());
            }
        });
    });

    ui.add_space(12.0);

    egui::ScrollArea::vertical().show(ui, |ui| {
        for user in users {
            let accent = if user.enabled {
                Some(colors::ACCENT_INDIGO)
            } else {
                None
            };
            glass_card(ui, accent, |ui| {
                ui.horizontal(|ui| {
                    let dot_color = if user.enabled {
                        colors::STATUS_ON
                    } else {
                        colors::STATUS_OFF
                    };
                    status_dot_glow(ui, dot_color, user.enabled);
                    ui.label(
                        RichText::new(&user.username)
                            .color(colors::TEXT_PRIMARY)
                            .strong()
                            .size(16.0),
                    );
                    pill_badge(
                        ui,
                        if user.enabled { "AKTIF" } else { "NONAKTIF" },
                        if user.enabled {
                            Color32::from_rgb(16, 84, 58)
                        } else {
                            Color32::from_rgb(40, 52, 74)
                        },
                        if user.enabled {
                            colors::STATUS_ON
                        } else {
                            colors::TEXT_MUTED
                        },
                    );
                    ui.label(
                        RichText::new(format!(
                            "ID: {}  |  SSH Keys: {}",
                            user.id,
                            user.ssh_public_keys.len()
                        ))
                        .color(colors::TEXT_MUTED)
                        .size(12.0),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if users.len() > 1
                            && ui
                                .add(glass_small_button("Hapus", Some(colors::STATUS_ERR)))
                                .clicked()
                        {
                            action = Some(UserAction::DeleteUser(user.id.clone()));
                        }
                        if ui.add(glass_small_button("Edit", None)).clicked() {
                            state.editor = Some(UserEditorModal::edit_user(user));
                        }
                    });
                });

                ui.add_space(8.0);
                if user.mounts.is_empty() {
                    ui.label(
                        RichText::new("Belum ada folder virtual terpasang.")
                            .color(colors::STATUS_WARN)
                            .size(12.0),
                    );
                } else {
                    glass_subpanel(ui, |ui| {
                        for (idx, m) in user.mounts.iter().enumerate() {
                            if idx > 0 {
                                ui.add_space(4.0);
                            }
                            ui.horizontal_wrapped(|ui| {
                                ui.monospace(
                                    RichText::new(&m.virtual_path)
                                        .color(colors::ACCENT_CYAN)
                                        .strong(),
                                );
                                ui.label(RichText::new("->").color(colors::TEXT_MUTED));
                                ui.monospace(
                                    RichText::new(&m.host_path).color(colors::TEXT_SECONDARY),
                                );
                                let (pbg, pfg) = match m.permission {
                                    MountPermission::ReadWrite => {
                                        (Color32::from_rgb(16, 84, 58), colors::STATUS_ON)
                                    }
                                    MountPermission::UploadOnly => {
                                        (Color32::from_rgb(120, 62, 14), colors::STATUS_WARN)
                                    }
                                    MountPermission::ReadOnly => {
                                        (Color32::from_rgb(14, 64, 110), colors::ACCENT_CYAN)
                                    }
                                };
                                pill_badge(ui, m.permission.label(), pbg, pfg);
                            });
                        }
                    });
                }
            });
            ui.add_space(10.0);
        }
    });

    if let Some(editor) = &mut state.editor {
        let mut close_modal = false;
        let title = if editor.is_new {
            "Tambah User & Virtual Mount"
        } else {
            "Edit User & Virtual Mount"
        };

        egui::Window::new(title)
            .collapsible(false)
            .resizable(true)
            .default_width(560.0)
            .show(ctx, |ui| {
                egui::Grid::new("user_editor_grid")
                    .num_columns(2)
                    .spacing([12.0, 8.0])
                    .show(ui, |ui| {
                        ui.label("Username:");
                        ui.text_edit_singleline(&mut editor.draft.username);
                        ui.end_row();

                        ui.label(if editor.is_new {
                            "Password:"
                        } else {
                            "Password Baru:"
                        });
                        ui.add(
                            egui::TextEdit::singleline(&mut editor.new_password)
                                .password(true)
                                .hint_text(if editor.is_new {
                                    "Wajib diisi"
                                } else {
                                    "Kosongkan jika tidak diubah"
                                }),
                        );
                        ui.end_row();

                        ui.label("Status Akun:");
                        ui.checkbox(&mut editor.draft.enabled, "Aktif");
                        ui.end_row();
                    });

                ui.separator();
                ui.label(RichText::new("Virtual Folder Mounts (Chroot/Jail)").strong());

                let mut remove_mount_idx: Option<usize> = None;
                for (idx, mount) in editor.draft.mounts.iter_mut().enumerate() {
                    ui.horizontal(|ui| {
                        ui.monospace(&mount.virtual_path);
                        ui.label("->");
                        ui.monospace(&mount.host_path);
                        egui::ComboBox::from_id_salt(format!("perm_mount_{}", idx))
                            .selected_text(mount.permission.label())
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut mount.permission,
                                    MountPermission::ReadOnly,
                                    MountPermission::ReadOnly.label(),
                                );
                                ui.selectable_value(
                                    &mut mount.permission,
                                    MountPermission::UploadOnly,
                                    MountPermission::UploadOnly.label(),
                                );
                                ui.selectable_value(
                                    &mut mount.permission,
                                    MountPermission::ReadWrite,
                                    MountPermission::ReadWrite.label(),
                                );
                            });
                        if ui.add(glass_small_button("×", Some(colors::STATUS_ERR))).clicked() {
                            remove_mount_idx = Some(idx);
                        }
                    });
                }
                if let Some(i) = remove_mount_idx {
                    editor.draft.mounts.remove(i);
                }

                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut editor.new_mount_vpath)
                            .desired_width(100.0)
                            .hint_text("/inbox"),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut editor.new_mount_host)
                            .desired_width(180.0)
                            .hint_text("D:\\InboxHP"),
                    );
                    if ui.button("Pilih Folder...").clicked() {
                        if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                            editor.new_mount_host = dir.to_string_lossy().to_string();
                        }
                    }
                    egui::ComboBox::from_id_salt("new_mount_perm")
                        .selected_text(editor.new_mount_perm.label())
                        .width(120.0)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                &mut editor.new_mount_perm,
                                MountPermission::ReadOnly,
                                MountPermission::ReadOnly.label(),
                            );
                            ui.selectable_value(
                                &mut editor.new_mount_perm,
                                MountPermission::UploadOnly,
                                MountPermission::UploadOnly.label(),
                            );
                            ui.selectable_value(
                                &mut editor.new_mount_perm,
                                MountPermission::ReadWrite,
                                MountPermission::ReadWrite.label(),
                            );
                        });
                    if ui
                        .add(glass_accent_button("+ Mount", colors::ACCENT_CYAN))
                        .clicked()
                    {
                        let vp = editor.new_mount_vpath.trim();
                        let hp = editor.new_mount_host.trim();
                        if !vp.is_empty() && !hp.is_empty() {
                            let norm_vp = if vp.starts_with('/') {
                                vp.to_string()
                            } else {
                                format!("/{}", vp)
                            };
                            editor.draft.mounts.push(VirtualMount {
                                virtual_path: norm_vp,
                                host_path: hp.to_string(),
                                permission: editor.new_mount_perm,
                            });
                            editor.new_mount_host.clear();
                        }
                    }
                });

                ui.separator();
                ui.label(RichText::new("SSH Public Keys (.pub) untuk SFTP").strong());
                let mut remove_key_idx: Option<usize> = None;
                for (idx, key) in editor.draft.ssh_public_keys.iter().enumerate() {
                    let preview = if key.len() > 54 {
                        format!("{}...", &key[..54])
                    } else {
                        key.clone()
                    };
                    ui.horizontal(|ui| {
                        ui.monospace(preview);
                        if ui.add(glass_small_button("×", Some(colors::STATUS_ERR))).clicked() {
                            remove_key_idx = Some(idx);
                        }
                    });
                }
                if let Some(i) = remove_key_idx {
                    editor.draft.ssh_public_keys.remove(i);
                }
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut editor.new_ssh_key_input)
                            .desired_width(320.0)
                            .hint_text("ssh-ed25519 AAAA..."),
                    );
                    if ui.button("+ Key").clicked() {
                        let k = editor.new_ssh_key_input.trim();
                        if !k.is_empty() {
                            editor.draft.ssh_public_keys.push(k.to_string());
                            editor.new_ssh_key_input.clear();
                        }
                    }
                    if ui.button("Import .pub").clicked() {
                        if let Some(path) = rfd::FileDialog::new()
                            .add_filter("SSH Public Key", &["pub"])
                            .pick_file()
                        {
                            if let Ok(content) = std::fs::read_to_string(path) {
                                let k = content.trim();
                                if !k.is_empty() {
                                    editor.draft.ssh_public_keys.push(k.to_string());
                                }
                            }
                        }
                    }
                });

                if let Some(err) = &editor.error_msg {
                    ui.label(RichText::new(err).color(colors::STATUS_ERR));
                }

                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(glass_accent_button("Simpan User", colors::STATUS_ON))
                        .clicked()
                    {
                        if editor.draft.username.trim().is_empty() {
                            editor.error_msg = Some("Username wajib diisi.".into());
                        } else if editor.is_new && editor.new_password.is_empty() {
                            editor.error_msg = Some("Password wajib diisi untuk user baru.".into());
                        } else {
                            let new_pwd = if editor.new_password.is_empty() {
                                None
                            } else {
                                Some(editor.new_password.clone())
                            };
                            action = Some(UserAction::SaveUser {
                                user: editor.draft.clone(),
                                new_password: new_pwd,
                                is_new: editor.is_new,
                            });
                            close_modal = true;
                        }
                    }
                    if ui.button("Batal").clicked() {
                        close_modal = true;
                    }
                });
            });

        if close_modal {
            state.editor = None;
        }
    }

    action
}
