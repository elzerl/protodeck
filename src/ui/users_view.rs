use egui::{CornerRadius, RichText, Stroke};
use uuid::Uuid;

use crate::config::models::{MountPermission, UserAccount, VirtualMount};
use crate::ui::colors;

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
        ui.heading(RichText::new("USERS & VIRTUAL FOLDERS (ACL)").color(colors::TEXT_PRIMARY));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .button(RichText::new("+ User Baru").color(colors::ACCENT_CYAN).strong())
                .clicked()
            {
                state.editor = Some(UserEditorModal::new_user());
            }
        });
    });

    ui.label(
        RichText::new("Petakan folder lokal ke jalur virtual (chroot/jail) dengan kontrol izin Read-Only, Upload-Only, atau Read-Write.")
            .color(colors::TEXT_MUTED)
            .size(12.0),
    );
    ui.add_space(8.0);

    egui::ScrollArea::vertical().show(ui, |ui| {
        for user in users {
            egui::Frame::new()
                .fill(colors::BG_CARD)
                .stroke(Stroke::new(1.0_f32, colors::BORDER))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::same(12))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let status_dot = if user.enabled { "●" } else { "○" };
                        let dot_color = if user.enabled {
                            colors::STATUS_ON
                        } else {
                            colors::STATUS_OFF
                        };
                        ui.label(RichText::new(status_dot).color(dot_color));
                        ui.label(RichText::new(&user.username).strong().size(15.0));
                        ui.label(
                            RichText::new(format!(
                                "(ID: {} | SSH Keys: {})",
                                user.id,
                                user.ssh_public_keys.len()
                            ))
                            .color(colors::TEXT_MUTED)
                            .size(12.0),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if users.len() > 1 && ui.small_button("Hapus").clicked() {
                                action = Some(UserAction::DeleteUser(user.id.clone()));
                            }
                            if ui.small_button("Edit").clicked() {
                                state.editor = Some(UserEditorModal::edit_user(user));
                            }
                        });
                    });

                    ui.add_space(4.0);
                    if user.mounts.is_empty() {
                        ui.label(
                            RichText::new("Belum ada folder virtual terpasang.")
                                .color(colors::STATUS_WARN)
                                .size(12.0),
                        );
                    } else {
                        for m in &user.mounts {
                            ui.horizontal(|ui| {
                                ui.monospace(
                                    RichText::new(&m.virtual_path).color(colors::ACCENT_CYAN),
                                );
                                ui.label("→");
                                ui.monospace(&m.host_path);
                                ui.label(
                                    RichText::new(format!("[{}]", m.permission.label()))
                                        .color(colors::TEXT_MUTED)
                                        .size(11.5),
                                );
                            });
                        }
                    }
                });
            ui.add_space(8.0);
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
            .default_width(540.0)
            .show(ctx, |ui| {
                egui::Grid::new("user_editor_grid")
                    .num_columns(2)
                    .spacing([10.0, 6.0])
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
                        ui.label("→");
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
                        if ui.small_button("×").clicked() {
                            remove_mount_idx = Some(idx);
                        }
                    });
                }
                if let Some(i) = remove_mount_idx {
                    editor.draft.mounts.remove(i);
                }

                ui.add_space(4.0);
                ui.horizontal(|ui| {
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
                    if ui.button("+ Mount").clicked() {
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
                        if ui.small_button("×").clicked() {
                            remove_key_idx = Some(idx);
                        }
                    });
                }
                if let Some(i) = remove_key_idx {
                    editor.draft.ssh_public_keys.remove(i);
                }
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut editor.new_ssh_key_input)
                            .desired_width(340.0)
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

                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("Simpan User").clicked() {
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
