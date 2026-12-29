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

## Prebuilt Windows Binary

- **Windows x64 portable executable (`v1.0.6`):** [dist/protodeck.exe](dist/protodeck.exe)
- **SHA-256 checksum:** [dist/SHA256SUMS.txt](dist/SHA256SUMS.txt)

### What's New in v1.0.6
- **Single-Instance Guard & Fixed Windows System Tray:** Prevents duplicate background instances and ghost tray icons. Left-click/double-click or **Show ProtoDeck** wakes & restores the window immediately via Win32 even while hidden, and **Exit ProtoDeck** cleanly shuts down servers, removes the tray icon, and exits.
- **Explicit "Exit App" + Clean X-to-Tray Flow:** Closing the window (`X`) quietly hides ProtoDeck to the System Tray without dropping active servers, while the dedicated **Exit App** button (in the Sidebar & Lock Screen) stops all servers and fully exits.
- **Upgraded Live Connection Monitor:** Added 4-column frosted glass KPI cards, a real-time 30-second Upload/Download area chart, Kick/Kick All controls for active streaming sessions, and a 5-minute Recent Connected Clients table (so fast WebDAV requests from Android Chrome / X-plore are immediately visible).
- **Previous features included:** Centered Master Password lock screen (Argon2id), clean professional monochrome glass UI, GitHub Check/Auto-Update (`elzerl/protodeck`), Dufs-style WebDAV + `No-Auth`, native `netsh.exe` Windows 11 Firewall helper, and **Uji Sendiri** diagnostics.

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
