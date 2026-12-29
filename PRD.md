# PRD: ProtoDeck — Multi-Protocol File Server & Connection Manager

Dokumen ini merupakan spesifikasi teknis siap pakai (`PRD.md`) untuk pengembangan aplikasi desktop Windows menggunakan **Pure Rust**. Aplikasi menyatukan server **WebDAV**, **SSH/SFTP**, dan **FTP/FTPS** dalam satu antarmuka grafis (GUI) ringan tanpa ketergantungan binary eksternal (`rclone`/`dufs`), lengkap dengan manajemen profil, keamanan lintas gateway/subnet, monitor koneksi real-time, dan integrasi Windows Firewall.

---

## 1. Ringkasan Produk & Masalah yang Diselesaikan

### Latar Belakang Masalah
Transfer file lintas segmen IP (beda gateway, misalnya dari smartphone Android via X-plore ke komputer kantor Windows) sering terhambat oleh:
* **Ketidakcocokan autentikasi:** Beberapa server ringan (seperti Dufs) mengirim header gabungan `Digest` + `Basic` yang memicu error `401` di klien WebDAV Android.
* **Koneksi FTP mudah terputus:** Port pasif acak dan timeout pendek pada FTP standar sering diblokir atau diputus oleh router lintas segmen.
* **Konfigurasi manual berulang:** Harus mengelola banyak skrip `.bat`, membuka terminal terpisah, dan mengatur aturan *Local Subnet* di Windows Firewall secara manual.

### Solusi Utama
Satu file executable Windows (`.exe`) berbasis Pure Rust yang memungkinkan pengguna memilih, mengonfigurasi, dan menjalankan satu atau beberapa protokol sekaligus (**WebDAV**, **SFTP/SSH**, **FTP/FTPS**, serta antarmuka **Web Upload Browser** opsional) lewat profil yang terkelola rapi dan berjalan senyap di System Tray.

---

## 2. Arsitektur & Tech Stack (Pure Rust)

Aplikasi menggunakan arsitektur **decoupled async**: thread UI (`egui`) sepenuhnya terpisah dari runtime jaringan (`tokio`) dan berkomunikasi melalui channel (`mpsc` & `watch`/`broadcast`) agar antarmuka tidak pernah freeze saat transfer file besar berlangsung.

| Lapisan | Crate / Teknologi | Alasan Pemilihan |
|---|---|---|
| GUI Framework | `eframe` + `egui` + `egui_extras` | Native, ringan (<30 MB RAM), 1 binary portable, responsif untuk tabel & log real-time. |
| Async Runtime | `tokio` (full) + `tokio-util` | Menangani ratusan koneksi simultan WebDAV, SFTP, dan FTP secara non-blocking dengan `CancellationToken`. |
| Engine WebDAV & HTTP | `axum` + `dav-server` | Kontrol penuh header HTTP: mendukung Strict Basic Auth (bebas error 401 di X-plore) dan halaman Web Upload fallback di port yang sama. |
| Engine SSH / SFTP | `russh` + `russh-sftp` | Pure Rust SFTP server dengan persistent host key Ed25519 agar klien tidak muncul peringatan kunci berubah tiap restart. |
| Engine FTP / FTPS | `libunftp` + custom VFS `StorageBackend` | Mendukung konfigurasi ketat Passive Port Range, Keep-Alive, External IP Override, dan VFS ACL terintegrasi. |
| Network & Firewall | `local-ip-address`, `if-addrs`, `netsh` / `ShellExecuteW` | Deteksi otomatis seluruh IP adapter (LAN/Wi-Fi) dan manajemen Inbound Rule Windows Firewall (`remoteip=any`). |
| Keamanan & Config | `serde`, `toml`, `argon2`, `chacha20poly1305`, `ipnet` | Penyimpanan profil permanen, hashing password akun, enkripsi kredensial lokal, dan filter CIDR. |
| System Integration | `tray-icon`, `qrcode`, `rfd` | Minimize ke System Tray Windows, generator QR Code cepat untuk HP, dan native folder picker. |

---

## 3. Spesifikasi Fitur Lengkap

### 3.1. Multi-Protocol Engine & Manajemen Profil
Pengguna dapat membuat beberapa profil koneksi dan memilih mana yang diaktifkan (tunggal maupun simultan di port berbeda):
* **Mode Pilihan Protokol per Profil:**
  * **WebDAV (Rekomendasi X-plore):** Mendukung mode autentikasi yang dapat dipilih: `Strict Basic Auth` (default), `Digest Auth`, atau `No-Auth + Secret Path Prefix` (misal `/inbox-9x2a/`). Tersedia opsi `Enable Browser Upload UI` agar alamat yang sama juga bisa dibuka di Chrome Android untuk drag-and-drop.
  * **SSH / SFTP:** Menggunakan 1 port TCP (default `2222`), mendukung autentikasi Password dan/atau SSH Public Key (`.pub`). Host key Ed25519 di-generate sekali dan disimpan persisten di folder data aplikasi.
  * **FTP / FTPS (Explicit TLS):** Dilengkapi pengaturan wajib Passive Port Range (default `50000-50050`), Idle Timeout yang dapat diperpanjang (default `300` detik), External IP Override, serta TCP Keep-Alive untuk mencegah pemutusan sepihak oleh router kantor.
* **Kontrol Instance:** Tombol `Start` / `Stop` per profil, `Start All` / `Stop All`, serta opsi `Auto-Start` saat aplikasi dibuka.
* **Interface Binding:** Pilih mengikat server ke `0.0.0.0` (semua adapter) atau IP adapter spesifik (misal hanya Ethernet kantor, bukan adapter VPN/VirtualBox).

### 3.2. Manajemen User, Folder Virtual (Virtual Mount) & Izin Akses
* **Virtual Filesystem (Chroot/Jail):** Pengguna dapat memetakan beberapa folder Windows asli ke satu struktur virtual tanpa mengekspos direktori sistem (`C:\Windows`):
  * Contoh: `D:\InboxHP` dipetakan ke `/inbox`, dan `E:\Arsip` dipetakan ke `/arsip`.
* **Granular Permission (ACL) per User & per Folder:**
  * `Read-Only` (hanya lihat & unduh)
  * `Upload-Only / Append` (bisa unggah file baru, tidak bisa menghapus atau menimpa file lama)
  * `Read-Write` (unggah, ubah nama, buat folder, hapus)
* **Proteksi Keamanan Path:** Canonicalization ketat untuk mencegah Path Traversal (`../` atau symlink escape) di seluruh protokol, serta penolakan karakter ilegal Windows (`< > : " | ? *`) dan reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`).

### 3.3. Cross-Gateway Network & Windows Firewall Assistant
Fitur khusus untuk memastikan koneksi antar-segmen IP langsung tembus tanpa pengaturan manual yang rumit:
* **Adapter & Gateway Inspector:** Menampilkan seluruh IPv4 aktif, subnet mask, dan status antarmuka secara otomatis.
* **Port Conflict Pre-Check:** Sebelum server dinyalakan, sistem mengecek apakah port target (misal `5000` atau `2222`) sedang dipakai aplikasi lain dan menampilkan peringatan beserta saran port bebas.
* **1-Click Windows Firewall Manager:**
  * Memeriksa apakah aturan firewall untuk port profil aktif sudah tersedia.
  * Tombol **"Buka Akses Lintas Gateway (Firewall)"** yang memicu UAC elevation (hanya untuk perintah `netsh` via `ShellExecuteW` `runas`) guna membuat aturan Inbound TCP dengan `remoteip=any` (menghindari pembatasan default Local Subnet Windows). Untuk profil FTP, aturan otomatis mencakup port kontrol + rentang Passive Ports.

### 3.4. Keamanan Jaringan, Filter IP & Anti Brute-Force
* **IP Whitelist / Blacklist (CIDR):** Membatasi akses hanya dari subnet IP HP/Wi-Fi tertentu (contoh: izinkan `192.168.110.0/24` dan `192.168.114.0/24`, tolak selainnya).
* **Rate Limiting & Auto-Ban:** Jika suatu IP gagal login 5x berturut-turut dalam 2 menit, IP tersebut otomatis diblokir sementara selama 10 menit (dengan tombol `Unban` manual di UI).
* **Bandwidth Throttling (Opsional):** Batas kecepatan unggah/unduh maksimal (MB/s) per profil agar transfer file besar tidak memacetkan jaringan kantor.

### 3.5. Live Connection Monitor & Audit Log
* **Active Sessions Table:** Menampilkan daftar klien yang sedang terhubung secara real-time: IP Klien, Protokol, Username, Status (`Idle` / `Uploading` / `Downloading`), Nama File Aktif, Kecepatan (MB/s), Durasi, serta tombol `Kick/Putus Koneksi`.
* **Transfer History & Activity Log:** Catatan aktivitas berwarna (`Info`, `Auth`, `Transfer`, `Warning`/`Error`) dengan kotak pencarian, filter level log, tombol `Clear`, dan ekspor ke `.csv` / `.log`.

### 3.6. Quick-Connect Panel (Integrasi Cepat Android / X-plore)
Setiap profil yang sedang berjalan menampilkan panel ringkas berisi:
* Alamat lengkap siap salin (1-klik Copy): `http://<IP>:5000/`, `sftp://<IP>:2222`, atau `ftp://<IP>:2121`.
* **QR Code Instan** untuk dipindai langsung dari HP (sangat cepat untuk membuka halaman Web Upload atau menyalin URL).
* **Panduan Mini Konfigurasi Klien:** Menampilkan parameter persis yang perlu diketik di X-plore (Host, Port, Path, Auth Type).

### 3.7. Integrasi Sistem Windows (Quality of Life)
* **System Tray Mode:** Menutup jendela utama (`X`) otomatis menyembunyikan aplikasi ke System Tray tanpa memutus server yang aktif. Klik kanan ikon tray menyediakan menu cepat: `Show Window`, `Start/Stop All`, `Copy Active URL`, dan `Exit`.
* **Run at Startup:** Toggle di Settings untuk mendaftarkan aplikasi ke Windows Startup (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`) dengan argumen `--minimized`.

---

## 4. Desain Antarmuka (UI/UX Layout)

Menggunakan tema **Dark Mode** modern berbasis `egui` dengan tata letak 3 zona:
1. **Top Bar:** Branding ProtoDeck, selector Active IP (LAN/Wi-Fi), tombol `Start All` / `Stop All`.
2. **Left Sidebar:** Navigasi (`Profiles`, `Live Monitor`, `Users & Folders`, `Firewall & Net`, `Security / IP`, `Activity Logs`, `Settings`) + `STATUS ENGINE` indikator real-time per profil.
3. **Main Workspace + Bottom Status Bar:** Tampilan aktif sesuai menu dan ringkasan koneksi, throughput Up/Down (MB/s), serta status Firewall.

---

## 5. Struktur Proyek & Skema Data

```text
protodeck/
├── Cargo.toml
├── PRD.md
├── src/
│   ├── main.rs                 # Entry point, Tokio runtime spawn, eframe launch
│   ├── app.rs                  # State utama UI & event loop channel receiver
│   ├── config/
│   │   ├── mod.rs              # Load/Save TOML + enkripsi kredensial (ChaCha20-Poly1305)
│   │   └── models.rs           # Struct Profile, User, VirtualMount, SecurityConfig
│   ├── core/
│   │   ├── mod.rs
│   │   ├── manager.rs          # Orchestrator Start/Stop/Restart server instances
│   │   ├── vfs.rs              # Virtual Filesystem + ACL + Path Traversal Guard
│   │   ├── auth.rs             # Verifikasi user, Argon2, CIDR filter, rate limiter & auto-ban
│   │   └── telemetry.rs        # Pelacakan sesi aktif, speed counter, bandwidth throttle, log broadcast
│   ├── servers/
│   │   ├── mod.rs              # Trait ServerInstance (async start/shutdown)
│   │   ├── webdav.rs           # Axum + dav-server (Strict Basic / Digest / Prefix + HTML upload)
│   │   ├── sftp.rs             # russh + russh-sftp + persistent Ed25519 key
│   │   └── ftp.rs              # libunftp + VFS backend + passive port range + keep-alive
│   ├── network/
│   │   ├── mod.rs
│   │   ├── interfaces.rs       # Deteksi NIC/IP aktif & cek port bentrok
│   │   └── firewall.rs         # Wrapper Windows netsh (UAC elevation helper via ShellExecuteW)
│   └── ui/
│       ├── mod.rs
│       ├── sidebar.rs          # Navigasi & status indikator
│       ├── profiles_view.rs    # Kartu profil, modal tambah/edit, QR popup & X-plore guide
│       ├── monitor_view.rs     # Tabel sesi real-time & tombol Kick
│       ├── users_view.rs       # Manajemen akun & virtual folder mapping
│       ├── network_view.rs     # Inspector IP & Windows Firewall assistant
│       ├── security_view.rs    # CIDR whitelist/blacklist & daftar IP terblokir
│       ├── logs_view.rs        # Activity log berwarna, filter, search, export CSV/LOG
│       ├── settings_view.rs    # Tray settings, Windows Startup Registry toggle, app info
│       └── tray.rs             # Integrasi System Tray Windows
```

---

## 6. Mitigasi Risiko & Edge Cases Khusus Windows

1. **Graceful Shutdown Tanpa Hang:** Setiap instance server menerima `tokio_util::sync::CancellationToken`. Saat tombol Stop ditekan atau aplikasi ditutup, koneksi aktif dihentikan bersih dan port langsung dilepas.
2. **Error 401 Klien Android (X-plore):** Pada `servers/webdav.rs`, mode default `strict_basic` hanya mengirim header `WWW-Authenticate: Basic realm="ProtoDeck"` (tanpa mencampur header `Digest`), dan menangani metode `PROPFIND`, `OPTIONS`, `MKCOL`, `MOVE`, `COPY`, `PUT`, `DELETE` sesuai RFC 4918.
3. **File Locking Windows:** Upload streaming ditulis ke file sementara (`.protodeck.part`) lalu di-flush dan di-rename secara atomik; jika koneksi terputus di tengah jalan, file sementara dibersihkan otomatis agar tidak mengunci file di Windows Explorer.
4. **Kompatibilitas Nama File & Path Windows:** Semua jalur virtual menggunakan `/`, dinormalisasi di `vfs.rs` dengan menolak karakter ilegal Windows (`< > : " | ? *`) serta reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`).
5. **UAC Elevation Minimal:** Aplikasi berjalan sebagai Standard User. Hak Administrator hanya diminta sementara lewat `ShellExecuteW` (`runas`) khusus saat pengguna menerapkan aturan Windows Firewall.

---

## 7. Roadmap Implementasi Bertahap

* **Fase 1 — Pondasi, UI Shell & Manajemen Profil:** Setup `Cargo.toml`, runtime Tokio + bridge channel ke `eframe`/`egui`, seluruh navigasi sidebar, CRUD Profil, CRUD User + Virtual Mounts, simpan/muat `config.toml`, deteksi IP adapter lokal.
* **Fase 2 — Engine WebDAV (Prioritas Utama) + Quick-Connect:** `vfs.rs` (chroot + ACL + path traversal guard), `servers/webdav.rs` (Strict Basic / Digest / Prefix No-Auth + HTML Upload UI), Copy URL, QR Code popup, panduan X-plore.
* **Fase 3 — Engine SFTP & FTP Anti-Drop:** `servers/sftp.rs` (`russh`/`russh-sftp` + persistent Ed25519 host key), `servers/ftp.rs` (`libunftp` + Passive Port Range + Keep-Alive + VFS backend), uji multi-protokol simultan.
* **Fase 4 — Live Monitor, Keamanan, Firewall & System Tray:** Telemetry sesi aktif + Kick, IP CIDR filter, auto-ban brute-force, 1-Click Windows Firewall, System Tray + Auto-Start Windows.
