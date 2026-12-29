# ProtoDeck

**ProtoDeck** is a Pure Rust desktop application for Windows that combines **WebDAV**, **SSH/SFTP**, and **FTP/FTPS** servers into a single portable `.exe` with a lightweight Dark Mode GUI (`eframe`/`egui`) — zero external binaries (`rclone`/`dufs`) required.

For the complete technical specification (in Indonesian), see [PRD.md](PRD.md).

## Key Features

- **Multi-Protocol Engine**
  - **WebDAV (Recommended for Android X-plore):** Configurable authentication — **Strict Basic Auth** (default, avoids `401` errors caused by mixed `Digest` + `Basic` headers), HTTP Digest Auth, or No-Auth + Secret Path Prefix — plus an optional drag-and-drop **Browser Upload UI** on the same port.
  - **SSH / SFTP:** Pure Rust (`russh` + `russh-sftp`) on a single TCP port with password and/or SSH public key (`.pub`) authentication and a persistent auto-generated **Ed25519** host key.
  - **FTP / FTPS (Explicit TLS):** Built on `libunftp` with configurable **Passive Port Range** (default `50000-50050`), extended **Idle Timeout** (default `300s`), TCP **Keep-Alive**, and **External IP override** for cross-gateway stability.
- **Virtual Filesystem (Chroot/Jail) & ACL**
  - Map local directories to virtual paths (e.g., `D:\InboxHP` -> `/inbox`, `E:\Arsip` -> `/arsip`) with per-user, per-folder permissions: **Read-Only**, **Upload-Only (Append)**, or **Read-Write**.
  - Strict canonicalization against path traversal (`../`) and symlink escapes, Windows illegal character & reserved device name filtering (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`), and atomic `.protodeck.part` uploads to prevent file locking and partial files on disconnect.
- **Cross-Gateway Network & 1-Click Windows Firewall Assistant**
  - Auto-detects active IPv4 adapters (LAN/Wi-Fi/VPN), checks for port conflicts with free-port suggestions, and provides a 1-click button to create Inbound TCP `remoteip=any` Windows Firewall rules via minimal UAC elevation (`ShellExecuteW` `runas` for `netsh` only).
- **Security & Telemetry**
  - CIDR IP Whitelist/Blacklist filtering, anti-brute-force **Auto-Ban** (with manual unban), and optional per-profile bandwidth throttling (MB/s).
  - Real-time **Live Connection Monitor** with session **Kick**, plus color-coded **Activity Logs** with search, level filters, and `.csv`/`.log` export.
- **Quick-Connect & Windows Integration**
  - 1-click Copy URL, instant **QR Code** popup, and **X-plore Android** configuration guide per profile.
  - Minimizes to the **Windows System Tray** without dropping active servers, and includes a Startup Registry toggle (`HKCU\...\Run` with `--minimized`).

## Architecture

ProtoDeck separates the `egui` UI thread from the `tokio` networking runtime using async channels (`mpsc` and `watch`), keeping the interface responsive during large transfers. Each server instance uses `tokio_util::sync::CancellationToken` for clean shutdown and immediate port release.

## Prebuilt Windows Binaries (`v1.0.7` — Publisher: Elzerl Studio)

- **Windows Installer / Setup (recommended — registers in Control Panel):** [dist/ProtoDeck-Setup.exe](dist/ProtoDeck-Setup.exe)
- **Windows x64 Portable executable:** [dist/protodeck.exe](dist/protodeck.exe)
- **SHA-256 checksums:** [dist/SHA256SUMS.txt](dist/SHA256SUMS.txt)

### What's New in v1.0.7
- **Windows Setup Installer (`ProtoDeck-Setup.exe`) & Publisher Metadata:** Installs cleanly into `%LOCALAPPDATA%\Programs\ProtoDeck`, registers in **Windows Control Panel → Programs and Features** & **Windows 11 Installed Apps** under publisher **Elzerl Studio** with icon, Start Menu & Desktop shortcuts, clean Uninstaller, and seamless in-app Auto-Update version sync.
- **Fixed Multi-Drive (`D:\` + `E:\`) & Optional Direct Root `/` Mounts:** Fixed VFS symlink/canonicalize checks on Windows drive roots, added bare drive normalization (`D:` -> `D:\`), added optional **"Mount langsung di root `/`" (without `/inbox` wrapper)** with full WebDAV/SFTP/FTP read-write support, auto-suggested unique drive paths (`/drive-d`, `/drive-e`), and duplicate mount guard.
- **Minimalist Top Bar, Rectangular Version Tag & Update Toast:** Streamlined header height (`46px`), replaced rounded version pill with a crisp rectangular monospace tag (`v1.0.7`), and added a floating frosted notification toast when checking updates (*"ProtoDeck sudah versi terbaru"* or *"Versi baru tersedia"*).
- **Automatic Log Cleanup Cycle:** Configurable periodic auto-pruning in **Activity Logs** (`Nonaktif`, `15 menit`, `30 menit`, `1 jam`, `6 jam`, `24 jam`, default `1 jam`).
- **Previous features included:** Single-instance guard, responsive Win32 System Tray (`Show`/`Exit`/left-click), **Exit App** button + `X`-to-Tray, upgraded **Live Monitor** with 30s bandwidth chart & 5-min recent clients, centered Master Password lock screen, clean monochrome glass UI, Dufs-style WebDAV, and native `netsh.exe` Windows 11 Firewall helper.

## Quick Start

### Prerequisites

- Rust toolchain (stable, Edition 2021)
- For cross-compiling Windows binaries from Linux: `x86_64-pc-windows-gnu` target and `gcc-mingw-w64-x86-64`

### Run Tests

```bash
cargo test
```

### Build (Native)

```bash
cargo build --release
```

### Cross-Compile for Windows (64-bit)

```bash
rustup target add x86_64-pc-windows-gnu
cargo build --release --target x86_64-pc-windows-gnu
```

The portable Windows executable is generated at `target/x86_64-pc-windows-gnu/release/protodeck.exe`.

## Default First-Run Credentials

On first launch, ProtoDeck generates a starter configuration with:

- **Username:** `admin`
- **Password:** `protodeck`

Please change the default password in the **Users & Folders** tab before exposing servers on a network.

## License

No license file is included yet.
