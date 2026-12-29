use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;
use thiserror::Error;
use uuid::Uuid;

use crate::config::models::{MountPermission, VirtualMount};

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

#[derive(Debug, Error)]
pub enum VfsError {
    #[error("Invalid path or forbidden Windows filename: {0}")]
    InvalidPath(String),
    #[error("Path traversal or symlink escape blocked: {0}")]
    TraversalBlocked(String),
    #[error("Permission denied for operation on: {0}")]
    PermissionDenied(String),
    #[error("Path not found: {0}")]
    NotFound(String),
    #[error("Resource already exists: {0}")]
    AlreadyExists(String),
    #[error("Cannot modify virtual root directory")]
    VirtualRootReadOnly,
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

impl VfsError {
    pub fn to_io_error(&self) -> io::Error {
        match self {
            VfsError::InvalidPath(m) => io::Error::new(io::ErrorKind::InvalidInput, m.clone()),
            VfsError::TraversalBlocked(m) => {
                io::Error::new(io::ErrorKind::PermissionDenied, m.clone())
            }
            VfsError::PermissionDenied(m) => {
                io::Error::new(io::ErrorKind::PermissionDenied, m.clone())
            }
            VfsError::NotFound(m) => io::Error::new(io::ErrorKind::NotFound, m.clone()),
            VfsError::AlreadyExists(m) => io::Error::new(io::ErrorKind::AlreadyExists, m.clone()),
            VfsError::VirtualRootReadOnly => {
                io::Error::new(io::ErrorKind::PermissionDenied, "Virtual root is read-only")
            }
            VfsError::Io(e) => io::Error::new(e.kind(), e.to_string()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VfsOp {
    Read,
    List,
    CreateNew,
    Overwrite,
    Delete,
    Rename,
}

#[derive(Debug, Clone)]
pub struct ResolvedMount {
    /// Normalized virtual mount path, e.g. `/inbox`
    pub virtual_path: String,
    /// Virtual mount name without leading slash, e.g. `inbox`
    pub mount_name: String,
    /// Host path as configured
    pub host_root: PathBuf,
    pub permission: MountPermission,
}

#[derive(Debug, Clone)]
pub enum ResolvedPath {
    VirtualRoot,
    Host {
        mount: ResolvedMount,
        host_path: PathBuf,
        virtual_path: String,
    },
}

#[derive(Debug, Clone)]
pub struct VfsEntry {
    pub name: String,
    pub virtual_path: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified: SystemTime,
    pub permission: MountPermission,
}

/// Virtual Filesystem with chroot/jail isolation, granular ACLs, and Windows path/symlink protection.
#[derive(Debug, Clone)]
pub struct VirtualFileSystem {
    mounts: Vec<ResolvedMount>,
}

impl VirtualFileSystem {
    pub fn new(mounts: &[VirtualMount]) -> Self {
        let mut seen = std::collections::HashSet::new();
        let mut resolved: Vec<ResolvedMount> = mounts
            .iter()
            .filter_map(|m| {
                let norm = normalize_mount_path(&m.virtual_path)?;
                let key = norm.to_ascii_lowercase();
                if !seen.insert(key) {
                    return None;
                }
                let mount_name = if norm == "/" {
                    "/".to_string()
                } else {
                    norm.trim_start_matches('/').to_string()
                };
                Some(ResolvedMount {
                    virtual_path: norm,
                    mount_name,
                    host_root: normalize_host_root(&m.host_path),
                    permission: m.permission,
                })
            })
            .collect();
        // Sort longest virtual_path first so named mounts (e.g. /drive-e) match before direct root '/'
        resolved.sort_by(|a, b| b.virtual_path.len().cmp(&a.virtual_path.len()));
        Self { mounts: resolved }
    }

    pub fn mounts(&self) -> &[ResolvedMount] {
        &self.mounts
    }

    /// Normalize and validate a virtual path, checking for traversal and Windows-illegal names.
    pub fn normalize_virtual_path(raw: &str) -> Result<String, VfsError> {
        let replaced = raw.replace('\\', "/");
        if replaced.contains('\0') {
            return Err(VfsError::InvalidPath("Path contains NUL byte".to_string()));
        }

        let mut segments: Vec<&str> = Vec::new();
        for seg in replaced.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                return Err(VfsError::TraversalBlocked(raw.to_string()));
            }
            validate_windows_segment(seg)?;
            segments.push(seg);
        }

        if segments.is_empty() {
            Ok("/".to_string())
        } else {
            Ok(format!("/{}", segments.join("/")))
        }
    }

    /// Resolve a virtual path to either a jailed host mount (including optional direct '/' root)
    /// or the Virtual Root container when no direct '/' mount is configured.
    pub fn resolve(&self, raw_vpath: &str) -> Result<ResolvedPath, VfsError> {
        let vpath = Self::normalize_virtual_path(raw_vpath)?;

        for mount in &self.mounts {
            let matched_rel = if mount.virtual_path == "/" {
                Some(vpath.trim_start_matches('/'))
            } else if vpath == mount.virtual_path {
                Some("")
            } else {
                vpath
                    .strip_prefix(&mount.virtual_path)
                    .and_then(|rest| rest.strip_prefix('/'))
            };

            if let Some(rel) = matched_rel {
                let host_path = resolve_jailed_host_path(&mount.host_root, rel)?;
                return Ok(ResolvedPath::Host {
                    mount: mount.clone(),
                    host_path,
                    virtual_path: vpath,
                });
            }
        }

        if vpath == "/" {
            return Ok(ResolvedPath::VirtualRoot);
        }

        Err(VfsError::NotFound(vpath))
    }

    /// Check permission and resolve path in one step.
    pub fn authorize(&self, raw_vpath: &str, op: VfsOp) -> Result<ResolvedPath, VfsError> {
        let resolved = self.resolve(raw_vpath)?;
        match &resolved {
            ResolvedPath::VirtualRoot => match op {
                VfsOp::Read | VfsOp::List => Ok(resolved),
                _ => Err(VfsError::VirtualRootReadOnly),
            },
            ResolvedPath::Host {
                mount,
                host_path,
                virtual_path,
            } => {
                // Disallow deleting/renaming the mount point itself
                if virtual_path == &mount.virtual_path
                    && matches!(op, VfsOp::Delete | VfsOp::Rename | VfsOp::Overwrite)
                {
                    return Err(VfsError::PermissionDenied(virtual_path.clone()));
                }

                let allowed = match mount.permission {
                    MountPermission::ReadOnly => matches!(op, VfsOp::Read | VfsOp::List),
                    MountPermission::UploadOnly => match op {
                        VfsOp::Read | VfsOp::List => true,
                        VfsOp::CreateNew => !host_path.exists(),
                        VfsOp::Overwrite | VfsOp::Delete | VfsOp::Rename => false,
                    },
                    MountPermission::ReadWrite => true,
                };

                if !allowed {
                    return Err(VfsError::PermissionDenied(virtual_path.clone()));
                }
                Ok(resolved)
            }
        }
    }

    /// Check whether writing to a path is allowed (handles CreateNew vs Overwrite for UploadOnly).
    pub fn authorize_write(&self, raw_vpath: &str) -> Result<(ResolvedMount, PathBuf), VfsError> {
        let resolved = self.resolve(raw_vpath)?;
        match resolved {
            ResolvedPath::VirtualRoot => Err(VfsError::VirtualRootReadOnly),
            ResolvedPath::Host {
                mount,
                host_path,
                virtual_path,
            } => {
                let exists = host_path.exists();
                let op = if exists {
                    VfsOp::Overwrite
                } else {
                    VfsOp::CreateNew
                };
                self.authorize(&virtual_path, op)?;
                Ok((mount, host_path))
            }
        }
    }

    pub fn metadata(&self, raw_vpath: &str) -> Result<VfsEntry, VfsError> {
        match self.authorize(raw_vpath, VfsOp::Read)? {
            ResolvedPath::VirtualRoot => Ok(VfsEntry {
                name: "/".to_string(),
                virtual_path: "/".to_string(),
                is_dir: true,
                size: 0,
                modified: SystemTime::now(),
                permission: MountPermission::ReadOnly,
            }),
            ResolvedPath::Host {
                mount,
                host_path,
                virtual_path,
            } => {
                let meta = fs::metadata(&host_path).map_err(|e| {
                    if e.kind() == io::ErrorKind::NotFound {
                        VfsError::NotFound(virtual_path.clone())
                    } else {
                        VfsError::Io(e)
                    }
                })?;
                let name = virtual_path
                    .rsplit('/')
                    .next()
                    .unwrap_or(&mount.mount_name)
                    .to_string();
                Ok(VfsEntry {
                    name,
                    virtual_path,
                    is_dir: meta.is_dir(),
                    size: if meta.is_dir() { 0 } else { meta.len() },
                    modified: meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                    permission: mount.permission,
                })
            }
        }
    }

    pub fn list_dir(&self, raw_vpath: &str) -> Result<Vec<VfsEntry>, VfsError> {
        match self.authorize(raw_vpath, VfsOp::List)? {
            ResolvedPath::VirtualRoot => {
                let mut entries = Vec::new();
                for mount in &self.mounts {
                    if mount.virtual_path == "/" {
                        continue;
                    }
                    let modified = fs::metadata(&mount.host_root)
                        .and_then(|m| m.modified())
                        .unwrap_or(SystemTime::UNIX_EPOCH);
                    entries.push(VfsEntry {
                        name: mount.mount_name.clone(),
                        virtual_path: mount.virtual_path.clone(),
                        is_dir: true,
                        size: 0,
                        modified,
                        permission: mount.permission,
                    });
                }
                entries.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
                Ok(entries)
            }
            ResolvedPath::Host {
                mount,
                host_path,
                virtual_path,
            } => {
                let mut entries = Vec::new();
                let mut seen_names = std::collections::HashSet::new();
                let rd = fs::read_dir(&host_path).map_err(|e| {
                    if e.kind() == io::ErrorKind::NotFound {
                        VfsError::NotFound(virtual_path.clone())
                    } else {
                        VfsError::Io(e)
                    }
                })?;

                for item in rd {
                    let entry = match item {
                        Ok(e) => e,
                        Err(_) => continue,
                    };
                    let name = entry.file_name().to_string_lossy().to_string();
                    // Hide internal incomplete atomic upload temp files
                    if name.ends_with(".protodeck.part") {
                        continue;
                    }
                    // Validate symlink doesn't escape jail (only canonicalize actual symlinks so
                    // Windows drive roots like D:\ and E:\ don't reject normal folders/files)
                    let child_path = entry.path();
                    if is_escaping_symlink(&mount.host_root, &child_path) {
                        continue;
                    }
                    let meta = match entry.metadata() {
                        Ok(m) => m,
                        Err(_) => continue,
                    };
                    let child_vpath = if virtual_path == "/" {
                        format!("/{}", name)
                    } else {
                        format!("{}/{}", virtual_path, name)
                    };
                    seen_names.insert(name.to_ascii_lowercase());
                    entries.push(VfsEntry {
                        name,
                        virtual_path: child_vpath,
                        is_dir: meta.is_dir(),
                        size: if meta.is_dir() { 0 } else { meta.len() },
                        modified: meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                        permission: mount.permission,
                    });
                }

                // If listing direct root '/' and additional named mounts also exist (e.g. /drive-e),
                // merge those virtual mounts into the root listing so both drives stay accessible!
                if virtual_path == "/" {
                    for extra in &self.mounts {
                        if extra.virtual_path == "/" || extra.mount_name.contains('/') {
                            continue;
                        }
                        if seen_names.insert(extra.mount_name.to_ascii_lowercase()) {
                            let modified = fs::metadata(&extra.host_root)
                                .and_then(|m| m.modified())
                                .unwrap_or(SystemTime::UNIX_EPOCH);
                            entries.push(VfsEntry {
                                name: extra.mount_name.clone(),
                                virtual_path: extra.virtual_path.clone(),
                                is_dir: true,
                                size: 0,
                                modified,
                                permission: extra.permission,
                            });
                        }
                    }
                }

                entries.sort_by(|a, b| {
                    b.is_dir
                        .cmp(&a.is_dir)
                        .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                });
                Ok(entries)
            }
        }
    }

    pub fn create_dir(&self, raw_vpath: &str) -> Result<(), VfsError> {
        match self.authorize(raw_vpath, VfsOp::CreateNew)? {
            ResolvedPath::VirtualRoot => Err(VfsError::VirtualRootReadOnly),
            ResolvedPath::Host { host_path, .. } => {
                if host_path.exists() {
                    return Err(VfsError::AlreadyExists(raw_vpath.to_string()));
                }
                fs::create_dir(&host_path)?;
                Ok(())
            }
        }
    }

    pub fn remove_file(&self, raw_vpath: &str) -> Result<(), VfsError> {
        match self.authorize(raw_vpath, VfsOp::Delete)? {
            ResolvedPath::VirtualRoot => Err(VfsError::VirtualRootReadOnly),
            ResolvedPath::Host { host_path, .. } => {
                if !host_path.exists() {
                    return Err(VfsError::NotFound(raw_vpath.to_string()));
                }
                fs::remove_file(&host_path)?;
                Ok(())
            }
        }
    }

    pub fn remove_dir(&self, raw_vpath: &str, recursive: bool) -> Result<(), VfsError> {
        match self.authorize(raw_vpath, VfsOp::Delete)? {
            ResolvedPath::VirtualRoot => Err(VfsError::VirtualRootReadOnly),
            ResolvedPath::Host { host_path, .. } => {
                if !host_path.exists() {
                    return Err(VfsError::NotFound(raw_vpath.to_string()));
                }
                if recursive {
                    fs::remove_dir_all(&host_path)?;
                } else {
                    fs::remove_dir(&host_path)?;
                }
                Ok(())
            }
        }
    }

    pub fn rename(&self, from_vpath: &str, to_vpath: &str) -> Result<(), VfsError> {
        let from_res = self.authorize(from_vpath, VfsOp::Rename)?;
        let to_res = self.authorize(to_vpath, VfsOp::Rename)?;
        match (from_res, to_res) {
            (
                ResolvedPath::Host {
                    host_path: from_host,
                    ..
                },
                ResolvedPath::Host {
                    host_path: to_host, ..
                },
            ) => {
                if !from_host.exists() {
                    return Err(VfsError::NotFound(from_vpath.to_string()));
                }
                crate::config::atomic_replace_file(&from_host, &to_host)?;
                Ok(())
            }
            _ => Err(VfsError::VirtualRootReadOnly),
        }
    }

    pub fn copy(&self, from_vpath: &str, to_vpath: &str) -> Result<(), VfsError> {
        let from_res = self.authorize(from_vpath, VfsOp::Read)?;
        let (_, to_host) = self.authorize_write(to_vpath)?;
        match from_res {
            ResolvedPath::Host {
                host_path: from_host,
                ..
            } => {
                if !from_host.exists() {
                    return Err(VfsError::NotFound(from_vpath.to_string()));
                }
                if from_host.is_dir() {
                    copy_dir_recursive(&from_host, &to_host)?;
                } else {
                    if let Some(parent) = to_host.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::copy(&from_host, &to_host)?;
                }
                Ok(())
            }
            ResolvedPath::VirtualRoot => Err(VfsError::VirtualRootReadOnly),
        }
    }

    /// Prepare an atomic temporary upload file path inside the destination's parent directory.
    pub fn prepare_atomic_upload(&self, raw_vpath: &str) -> Result<AtomicUploadTarget, VfsError> {
        let (mount, final_path) = self.authorize_write(raw_vpath)?;
        let parent = final_path
            .parent()
            .ok_or_else(|| VfsError::InvalidPath(raw_vpath.to_string()))?;
        if !parent.exists() {
            return Err(VfsError::NotFound(parent.to_string_lossy().to_string()));
        }
        let file_name = final_path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| VfsError::InvalidPath(raw_vpath.to_string()))?;
        let temp_name = format!(
            ".{}.{}.protodeck.part",
            file_name,
            &Uuid::new_v4().simple().to_string()[..8]
        );
        let temp_path = parent.join(temp_name);
        Ok(AtomicUploadTarget {
            temp_path,
            final_path,
            allow_overwrite: mount.permission == MountPermission::ReadWrite,
            committed: false,
        })
    }
}

/// Manages a temporary `.protodeck.part` file that automatically cleans itself up if dropped uncommitted.
/// Prevents Windows Explorer file-locking and partial corrupted files on abrupt mobile disconnects.
#[derive(Debug)]
pub struct AtomicUploadTarget {
    pub temp_path: PathBuf,
    pub final_path: PathBuf,
    pub allow_overwrite: bool,
    committed: bool,
}

impl AtomicUploadTarget {
    pub fn commit(mut self) -> Result<(), VfsError> {
        if !self.allow_overwrite && self.final_path.exists() {
            let _ = fs::remove_file(&self.temp_path);
            return Err(VfsError::PermissionDenied(
                self.final_path.to_string_lossy().to_string(),
            ));
        }
        crate::config::atomic_replace_file(&self.temp_path, &self.final_path)?;
        self.committed = true;
        Ok(())
    }

    pub fn abort(mut self) {
        let _ = fs::remove_file(&self.temp_path);
        self.committed = true;
    }
}

impl Drop for AtomicUploadTarget {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.temp_path);
        }
    }
}

/// Normalizes Windows host paths, ensuring bare drive letters like `"D:"` become `"D:\\"`.
pub fn normalize_host_root(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return PathBuf::from(format!("{}\\", trimmed));
    }
    PathBuf::from(trimmed)
}

fn normalize_mount_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim().replace('\\', "/");
    if trimmed.is_empty() || trimmed == "/" || trimmed == "." {
        return Some("/".to_string());
    }
    let parts: Vec<&str> = trimmed
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if parts.is_empty() {
        return Some("/".to_string());
    }
    for p in &parts {
        if *p == ".." || validate_windows_segment(p).is_err() {
            return None;
        }
    }
    Some(format!("/{}", parts.join("/")))
}

pub fn validate_windows_segment(seg: &str) -> Result<(), VfsError> {
    if seg.is_empty() || seg == "." || seg == ".." {
        return Err(VfsError::InvalidPath(seg.to_string()));
    }
    // Reject Windows illegal characters & ASCII control chars
    for ch in seg.chars() {
        if ch < '\x20' || matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
            return Err(VfsError::InvalidPath(seg.to_string()));
        }
    }
    // Reject trailing space or dot (Windows Explorer restriction)
    if seg.ends_with(' ') || seg.ends_with('.') {
        return Err(VfsError::InvalidPath(seg.to_string()));
    }
    // Reject Windows reserved device names (e.g. CON, NUL, COM1.txt, LPT2)
    let stem = seg.split('.').next().unwrap_or(seg).to_ascii_uppercase();
    if WINDOWS_RESERVED_NAMES.contains(&stem.as_str()) {
        return Err(VfsError::InvalidPath(seg.to_string()));
    }
    Ok(())
}

fn resolve_jailed_host_path(host_root: &Path, rel: &str) -> Result<PathBuf, VfsError> {
    let canon_root = fs::canonicalize(host_root).map_err(|_| {
        VfsError::NotFound(format!(
            "Mount root missing: {}",
            host_root.to_string_lossy()
        ))
    })?;

    let mut target = canon_root.clone();
    if !rel.is_empty() {
        for seg in rel.split('/') {
            if seg.is_empty() {
                continue;
            }
            validate_windows_segment(seg)?;
            let next = target.join(seg);
            match fs::symlink_metadata(&next) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        let canon_next = fs::canonicalize(&next)
                            .map_err(|_| VfsError::TraversalBlocked(rel.to_string()))?;
                        if !canon_next.starts_with(&canon_root) {
                            return Err(VfsError::TraversalBlocked(rel.to_string()));
                        }
                        target = canon_next;
                    } else {
                        // Normal non-symlink child under already-canonicalized jailed root
                        target = next;
                    }
                }
                Err(_) => {
                    // Non-existent destination path (e.g. new upload / MKCOL)
                    if let Some(Component::ParentDir) = Path::new(seg).components().next() {
                        return Err(VfsError::TraversalBlocked(rel.to_string()));
                    }
                    target = next;
                }
            }
        }
    }

    if !target.starts_with(&canon_root) {
        return Err(VfsError::TraversalBlocked(rel.to_string()));
    }

    Ok(target)
}

fn is_escaping_symlink(host_root: &Path, child: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(child) else {
        // Unreadable protected OS entry (e.g. System Volume Information on Windows drive root)
        return true;
    };
    if !meta.file_type().is_symlink() {
        return false;
    }
    let Ok(canon_root) = fs::canonicalize(host_root) else {
        return true;
    };
    match fs::canonicalize(child) {
        Ok(canon_child) => !canon_child.starts_with(&canon_root),
        Err(_) => true,
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), VfsError> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let dst_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &dst_path)?;
        } else if ty.is_file() {
            fs::copy(entry.path(), dst_path)?;
        }
    }
    Ok(())
}
