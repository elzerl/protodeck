use protodeck::config::models::{
    IpFilterMode, MountPermission, ProtocolKind, SecurityConfig, ServerProfile, UserAccount,
    VirtualMount, WebDavAuthMode,
};
use protodeck::config::{ConfigCrypto, ConfigStore};
use protodeck::core::auth::{hash_password, verify_password, IpBlockReason, SecurityGuard};
use protodeck::core::manager::ServerManager;
use protodeck::core::telemetry::TelemetryHub;
use protodeck::core::vfs::{VfsError, VfsOp, VirtualFileSystem};
use protodeck::network::firewall::build_netsh_add_command;
use protodeck::network::interfaces::{check_port_available, find_free_port};
use protodeck::servers::sftp::load_or_create_ed25519_key;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

#[test]
fn test_config_store_and_chacha20_encryption() {
    let dir = TempDir::new().unwrap();
    let store = ConfigStore::in_dir(dir.path().to_path_buf()).unwrap();
    let cfg = store.load_or_init().unwrap();
    assert_eq!(cfg.users.len(), 1);
    assert_eq!(cfg.profiles.len(), 3);
    assert!(verify_password("protodeck", &cfg.users[0].password_hash));
    assert!(!verify_password("wrong", &cfg.users[0].password_hash));

    let secret = "sensitive-ha1-token";
    let enc = store.crypto.encrypt_string(secret).unwrap();
    assert!(enc.starts_with("enc:v1:"));
    assert_eq!(store.crypto.decrypt_string(&enc).unwrap(), secret);

    // Reload persisted config.toml
    let reloaded = store.load_or_init().unwrap();
    assert_eq!(reloaded.profiles.len(), 3);
    assert_eq!(reloaded.users[0].username, "admin");
}

#[test]
fn test_vfs_chroot_acl_windows_guards_and_atomic_cleanup() {
    let tmp = TempDir::new().unwrap();
    let inbox_dir = tmp.path().join("inbox");
    let arsip_dir = tmp.path().join("arsip");
    let drop_dir = tmp.path().join("drop");
    fs::create_dir_all(&inbox_dir).unwrap();
    fs::create_dir_all(&arsip_dir).unwrap();
    fs::create_dir_all(&drop_dir).unwrap();

    fs::write(arsip_dir.join("readonly.txt"), b"important").unwrap();
    fs::write(drop_dir.join("existing.txt"), b"do-not-overwrite").unwrap();

    let vfs = VirtualFileSystem::new(&[
        VirtualMount {
            virtual_path: "/inbox".into(),
            host_path: inbox_dir.to_string_lossy().into(),
            permission: MountPermission::ReadWrite,
        },
        VirtualMount {
            virtual_path: "/arsip".into(),
            host_path: arsip_dir.to_string_lossy().into(),
            permission: MountPermission::ReadOnly,
        },
        VirtualMount {
            virtual_path: "/drop".into(),
            host_path: drop_dir.to_string_lossy().into(),
            permission: MountPermission::UploadOnly,
        },
    ]);

    // Virtual root lists all 3 mounts
    let root_entries = vfs.list_dir("/").unwrap();
    assert_eq!(root_entries.len(), 3);

    // Path traversal & Windows forbidden filename guards
    assert!(matches!(
        vfs.resolve("/inbox/../etc/passwd"),
        Err(VfsError::TraversalBlocked(_))
    ));
    assert!(matches!(
        vfs.resolve("/inbox/CON.txt"),
        Err(VfsError::InvalidPath(_))
    ));
    assert!(matches!(
        vfs.resolve("/inbox/NUL"),
        Err(VfsError::InvalidPath(_))
    ));
    assert!(matches!(
        vfs.resolve("/inbox/bad:name*.txt"),
        Err(VfsError::InvalidPath(_))
    ));
    assert!(matches!(
        vfs.resolve("/inbox/trailing."),
        Err(VfsError::InvalidPath(_))
    ));

    // ReadOnly ACL enforcement
    assert!(vfs.authorize("/arsip/readonly.txt", VfsOp::Read).is_ok());
    assert!(matches!(
        vfs.authorize("/arsip/readonly.txt", VfsOp::Delete),
        Err(VfsError::PermissionDenied(_))
    ));
    assert!(matches!(
        vfs.prepare_atomic_upload("/arsip/new.txt"),
        Err(VfsError::PermissionDenied(_))
    ));

    // UploadOnly ACL enforcement: create new allowed, overwrite/delete denied
    let new_upload = vfs.prepare_atomic_upload("/drop/brand_new.txt").unwrap();
    fs::write(&new_upload.temp_path, b"hello").unwrap();
    new_upload.commit().unwrap();
    assert_eq!(
        fs::read_to_string(drop_dir.join("brand_new.txt")).unwrap(),
        "hello"
    );
    assert!(matches!(
        vfs.prepare_atomic_upload("/drop/existing.txt"),
        Err(VfsError::PermissionDenied(_))
    ));
    assert!(matches!(
        vfs.remove_file("/drop/existing.txt"),
        Err(VfsError::PermissionDenied(_))
    ));

    // Aborted/dropped atomic upload cleans up .protodeck.part automatically
    let temp_part_path = {
        let aborted = vfs.prepare_atomic_upload("/inbox/interrupted.bin").unwrap();
        fs::write(&aborted.temp_path, b"partial-data").unwrap();
        assert!(aborted.temp_path.exists());
        aborted.temp_path.clone()
    };
    assert!(!temp_part_path.exists());
    assert!(!inbox_dir.join("interrupted.bin").exists());
}

#[test]
fn test_security_guard_cidr_and_brute_force_autoban() {
    let sec_cfg = SecurityConfig {
        ip_filter_mode: IpFilterMode::AllowList,
        allowed_cidrs: vec!["192.168.110.0/24".into(), "192.168.114.0/24".into()],
        blocked_cidrs: vec![],
        max_failed_attempts: 5,
        fail_window_secs: 120,
        ban_duration_secs: 600,
    };
    let guard = SecurityGuard::new(sec_cfg, ConfigCrypto::from_key([7u8; 32]));

    let phone_ip: IpAddr = "192.168.110.42".parse().unwrap();
    let office_ip: IpAddr = "192.168.114.248".parse().unwrap();
    let stranger_ip: IpAddr = "10.99.0.1".parse().unwrap();

    assert!(guard.check_ip(phone_ip).is_ok());
    assert!(guard.check_ip(office_ip).is_ok());
    assert_eq!(
        guard.check_ip(stranger_ip),
        Err(IpBlockReason::NotInWhitelist)
    );

    // 4 failures -> not banned yet; 5th failure -> auto-banned
    for _ in 0..4 {
        assert!(!guard.record_auth_failure(phone_ip, "admin", ProtocolKind::WebDav));
    }
    assert!(guard.record_auth_failure(phone_ip, "admin", ProtocolKind::WebDav));
    assert!(matches!(
        guard.check_ip(phone_ip),
        Err(IpBlockReason::AutoBanned { .. })
    ));
    assert_eq!(guard.list_banned().len(), 1);

    // Manual unban restores access
    assert!(guard.unban_ip(phone_ip));
    assert!(guard.check_ip(phone_ip).is_ok());
}

#[test]
fn test_firewall_netsh_command_and_persistent_ed25519_key() {
    let mut ftp_profile = ServerProfile::default();
    ftp_profile.name = "FTP Anti-Drop".into();
    ftp_profile.protocol = ProtocolKind::Ftp;
    ftp_profile.port = 2121;
    ftp_profile.ftp_passive_start = 50000;
    ftp_profile.ftp_passive_end = 50050;

    let cmd = build_netsh_add_command(&ftp_profile);
    assert!(cmd.contains("localport=2121,50000-50050"));
    assert!(cmd.contains("remoteip=any"));

    let tmp = TempDir::new().unwrap();
    let key_path = tmp.path().join("sftp_host_ed25519.key");
    let k1 = load_or_create_ed25519_key(&key_path).unwrap();
    let k2 = load_or_create_ed25519_key(&key_path).unwrap();
    assert_eq!(k1.public_key().fingerprint(Default::default()), k2.public_key().fingerprint(Default::default()));
}

#[tokio::test]
async fn test_multi_protocol_webdav_sftp_ftp_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let inbox_dir = tmp.path().join("inbox");
    let arsip_dir = tmp.path().join("arsip");
    fs::create_dir_all(&inbox_dir).unwrap();
    fs::create_dir_all(&arsip_dir).unwrap();
    fs::write(arsip_dir.join("hello.txt"), b"from-arsip").unwrap();

    let crypto = ConfigCrypto::from_key([42u8; 32]);
    let security = SecurityGuard::new(SecurityConfig::default(), crypto.clone());
    let telemetry = TelemetryHub::new();
    let manager = ServerManager::new(security.clone(), telemetry.clone(), tmp.path().to_path_buf());

    let user = UserAccount {
        id: "u1".into(),
        username: "admin".into(),
        password_hash: hash_password("secret123").unwrap(),
        digest_ha1_enc: Some(security.encrypt_digest_ha1("admin", "secret123").unwrap()),
        ssh_public_keys: vec![],
        enabled: true,
        mounts: vec![
            VirtualMount {
                virtual_path: "/inbox".into(),
                host_path: inbox_dir.to_string_lossy().into(),
                permission: MountPermission::ReadWrite,
            },
            VirtualMount {
                virtual_path: "/arsip".into(),
                host_path: arsip_dir.to_string_lossy().into(),
                permission: MountPermission::ReadOnly,
            },
        ],
    };

    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let webdav_port = find_free_port(lo, 15000).unwrap();
    let sftp_port = find_free_port(lo, webdav_port + 1).unwrap();
    let ftp_port = find_free_port(lo, sftp_port + 1).unwrap();

    let webdav_profile = ServerProfile {
        id: "p_webdav".into(),
        name: "Test WebDAV".into(),
        protocol: ProtocolKind::WebDav,
        bind_ip: "127.0.0.1".into(),
        port: webdav_port,
        allowed_users: vec!["u1".into()],
        webdav_auth_mode: WebDavAuthMode::StrictBasic,
        enable_browser_ui: true,
        ..ServerProfile::default()
    };

    let sftp_profile = ServerProfile {
        id: "p_sftp".into(),
        name: "Test SFTP".into(),
        protocol: ProtocolKind::Sftp,
        bind_ip: "127.0.0.1".into(),
        port: sftp_port,
        allowed_users: vec!["u1".into()],
        ..ServerProfile::default()
    };

    let ftp_profile = ServerProfile {
        id: "p_ftp".into(),
        name: "Test FTP".into(),
        protocol: ProtocolKind::Ftp,
        bind_ip: "127.0.0.1".into(),
        port: ftp_port,
        allowed_users: vec!["u1".into()],
        ftp_passive_start: 51000,
        ftp_passive_end: 51020,
        ..ServerProfile::default()
    };

    // Start all 3 protocols concurrently!
    manager
        .start_all(
            vec![webdav_profile.clone(), sftp_profile.clone(), ftp_profile.clone()],
            vec![user.clone()],
        )
        .await;
    tokio::time::sleep(Duration::from_millis(250)).await;

    // Port conflict pre-check must detect webdav_port as busy and suggest a free port
    let conflict = check_port_available("127.0.0.1", webdav_port);
    assert!(!conflict.available);
    assert!(conflict.suggested_port.is_some());

    // 1. Verify WebDAV Strict Basic Auth header (critical X-plore Android fix: Basic ONLY, NO Digest!)
    let client = reqwest::Client::new();
    let base_url = format!("http://127.0.0.1:{}", webdav_port);
    let unauth = client.get(format!("{}/", base_url)).send().await.unwrap();
    assert_eq!(unauth.status(), 401);
    let www_auth = unauth
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(www_auth, "Basic realm=\"ProtoDeck\"");
    assert!(!www_auth.contains("Digest"));

    // 2. Verify WebDAV PUT -> GET -> DELETE on ReadWrite mount (/inbox)
    let put_resp = client
        .put(format!("{}/inbox/note.txt", base_url))
        .basic_auth("admin", Some("secret123"))
        .body("Halo dari Android X-plore!")
        .send()
        .await
        .unwrap();
    assert!(put_resp.status().is_success());

    let get_resp = client
        .get(format!("{}/inbox/note.txt", base_url))
        .basic_auth("admin", Some("secret123"))
        .send()
        .await
        .unwrap();
    assert_eq!(get_resp.status(), 200);
    assert_eq!(get_resp.text().await.unwrap(), "Halo dari Android X-plore!");

    // 3. Verify WebDAV ReadOnly ACL enforcement on /arsip
    let ro_put = client
        .put(format!("{}/arsip/hack.txt", base_url))
        .basic_auth("admin", Some("secret123"))
        .body("blocked")
        .send()
        .await
        .unwrap();
    assert_eq!(ro_put.status(), 403);

    // 4. Verify WebDAV Browser Upload UI (HTML response on Accept: text/html)
    let html_resp = client
        .get(format!("{}/inbox", base_url))
        .header("Accept", "text/html")
        .basic_auth("admin", Some("secret123"))
        .send()
        .await
        .unwrap();
    assert_eq!(html_resp.status(), 200);
    let html = html_resp.text().await.unwrap();
    assert!(html.contains("ProtoDeck Dufs-Style WebDAV File Manager"));
    assert!(html.contains("href=\"/inbox/note.txt\""));
    assert!(!html.contains("note%2Etxt"));

    // 4b. Verify /__protodeck_health & /favicon.ico (unauthenticated)
    let health_resp = client
        .get(format!("{}/__protodeck_health", base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(health_resp.status(), 200);
    let health_body = health_resp.text().await.unwrap();
    assert!(health_body.contains("ProtoDeck"));

    let favicon_resp = client
        .get(format!("{}/favicon.ico", base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(favicon_resp.status(), 200);

    // 4c. Verify Browser ?action=mkdir
    let mkdir_resp = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
        .post(format!("{}/inbox?action=mkdir", base_url))
        .basic_auth("admin", Some("secret123"))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body("name=FotoHP")
        .send()
        .await
        .unwrap();
    assert_eq!(mkdir_resp.status(), 303);
    assert!(inbox_dir.join("FotoHP").is_dir());

    // 4d. Verify Browser multipart upload > 2 MB succeeds (DefaultBodyLimit disabled)
    let boundary = "----ProtoDeckTestBoundary";
    let payload_size = 3 * 1024 * 1024 + 1234;
    let mut mp_body = Vec::with_capacity(payload_size + 256);
    mp_body.extend_from_slice(
        format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"big_mobile.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n",
            b = boundary
        )
        .as_bytes(),
    );
    mp_body.resize(mp_body.len() + payload_size, 0xAB);
    mp_body.extend_from_slice(format!("\r\n--{b}--\r\n", b = boundary).as_bytes());
    let big_upload_resp = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
        .post(format!("{}/inbox?action=upload", base_url))
        .basic_auth("admin", Some("secret123"))
        .header(
            "Content-Type",
            format!("multipart/form-data; boundary={}", boundary),
        )
        .body(mp_body)
        .send()
        .await
        .unwrap();
    assert_eq!(big_upload_resp.status(), 303);
    assert_eq!(
        fs::metadata(inbox_dir.join("big_mobile.bin"))
            .unwrap()
            .len(),
        payload_size as u64
    );

    // 4e. Verify Self-Test ("Uji Sendiri") passes cleanly on WebDAV, SFTP, and FTP
    for (p, expect_proto) in [
        (&webdav_profile, ProtocolKind::WebDav),
        (&sftp_profile, ProtocolKind::Sftp),
        (&ftp_profile, ProtocolKind::Ftp),
    ] {
        let report = protodeck::network::selftest::run_profile_self_test(
            p.clone(),
            vec![user.clone()],
            SecurityConfig::default(),
            0,
            "127.0.0.1".to_string(),
            true,
        )
        .await;
        assert_eq!(report.protocol, expect_proto);
        assert_eq!(
            report.fail_count(),
            0,
            "Unexpected self-test failures for {:?}: {:?}",
            expect_proto,
            report.checks
        );
    }

    // 5. Verify SFTP server responds with SSH-2.0 banner
    let mut sftp_sock = TcpStream::connect(format!("127.0.0.1:{}", sftp_port))
        .await
        .unwrap();
    let mut ssh_banner = [0u8; 64];
    let n = sftp_sock.read(&mut ssh_banner).await.unwrap();
    let banner_str = String::from_utf8_lossy(&ssh_banner[..n]);
    assert!(banner_str.starts_with("SSH-2.0-"), "Got banner: {}", banner_str);
    drop(sftp_sock);

    // 6. Verify FTP server responds with 220 ProtoDeck greeting
    let mut ftp_sock = TcpStream::connect(format!("127.0.0.1:{}", ftp_port))
        .await
        .unwrap();
    let mut ftp_banner = [0u8; 128];
    let n = ftp_sock.read(&mut ftp_banner).await.unwrap();
    let ftp_str = String::from_utf8_lossy(&ftp_banner[..n]);
    assert!(
        ftp_str.starts_with("220 ") && ftp_str.contains("ProtoDeck"),
        "Got FTP banner: {}",
        ftp_str
    );
    drop(ftp_sock);

    // 7. Verify graceful shutdown releases ports immediately
    manager.stop_all().await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(check_port_available("127.0.0.1", webdav_port).available);
    assert!(check_port_available("127.0.0.1", sftp_port).available);
    assert!(check_port_available("127.0.0.1", ftp_port).available);
}

#[test]
fn test_config_overwrite_and_icon_renderer() {
    // ConfigStore::save must overwrite an existing config.toml cleanly multiple times
    let dir = TempDir::new().unwrap();
    let store = ConfigStore::in_dir(dir.path().to_path_buf()).unwrap();
    let mut cfg = store.load_or_init().unwrap();
    cfg.general.start_minimized = true;
    store.save(&cfg).unwrap();
    cfg.general.start_minimized = false;
    store.save(&cfg).unwrap();
    let reloaded = store.load_or_init().unwrap();
    assert!(!reloaded.general.start_minimized);

    // Procedural icon renderer exact RGBA buffer size and non-transparent pixels
    let rgba = protodeck::ui::icon::render_app_icon_rgba(64);
    assert_eq!(rgba.len(), 64 * 64 * 4);
    assert!(rgba.chunks_exact(4).any(|px| px[3] > 200));
    assert!(rgba.chunks_exact(4).any(|px| px[3] == 0)); // rounded transparent corners
}

#[test]
fn test_netsh_firewall_parser_and_cmd_script() {
    use protodeck::network::firewall::{
        build_firewall_cmd_script, evaluate_profile_firewall, parse_netsh_rules, port_spec_matches,
        remote_ip_is_any, FirewallRuleStatus,
    };

    assert!(port_spec_matches("5000", 5000));
    assert!(port_spec_matches("5000-5010", 5005));
    assert!(port_spec_matches("2121, 50000-50050", 50025));
    assert!(!port_spec_matches("2121, 50000-50050", 8080));
    assert!(remote_ip_is_any("Any"));
    assert!(remote_ip_is_any("0.0.0.0-255.255.255.255"));
    assert!(!remote_ip_is_any("LocalSubnet"));

    let exe = std::path::Path::new(r"C:\Apps\protodeck.exe");

    // 1. Exact rule name with RemoteIP: Any -> ConfiguredAnyIp
    let sample_any = r#"
Rule Name:                            ProtoDeck-WebDAV-5000
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
Profiles:                             Domain,Private,Public
LocalIP:                              Any
RemoteIP:                             Any
Protocol:                             TCP
LocalPort:                            5000
Action:                               Allow
"#;
    let eval1 = evaluate_profile_firewall(
        &parse_netsh_rules(sample_any),
        "ProtoDeck-WebDAV-5000",
        5000,
        Some(exe),
    );
    assert_eq!(eval1.status, FirewallRuleStatus::ConfiguredAnyIp);
    assert!(!eval1.has_blocking_app_rule);

    // 2. Manual custom-named rule matching TCP port + RemoteIP: Any -> ConfiguredAnyIp
    let sample_custom = r#"
Rule Name:                            Allow Port 5000
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
RemoteIP:                             Any
Protocol:                             TCP
LocalPort:                            5000
Action:                               Allow
"#;
    let eval2 = evaluate_profile_firewall(
        &parse_netsh_rules(sample_custom),
        "ProtoDeck-WebDAV-5000",
        5000,
        Some(exe),
    );
    assert_eq!(eval2.status, FirewallRuleStatus::ConfiguredAnyIp);

    // 3. Rule restricted to LocalSubnet -> ConfiguredRestricted
    let sample_restricted = r#"
Rule Name:                            ProtoDeck-WebDAV-5000
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
RemoteIP:                             LocalSubnet
Protocol:                             TCP
LocalPort:                            5000
Action:                               Allow
"#;
    let eval3 = evaluate_profile_firewall(
        &parse_netsh_rules(sample_restricted),
        "ProtoDeck-WebDAV-5000",
        5000,
        Some(exe),
    );
    assert_eq!(eval3.status, FirewallRuleStatus::ConfiguredRestricted);

    // 4. Inbound Block rule targeting exe placed AFTER Allow rule must still set has_blocking_app_rule
    let sample_block_after = r#"
Rule Name:                            ProtoDeck-WebDAV-5000
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
RemoteIP:                             Any
Protocol:                             TCP
LocalPort:                            5000
Action:                               Allow

Rule Name:                            Windows Defender Block
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
Program:                              C:\Apps\protodeck.exe
Protocol:                             Any
LocalPort:                            Any
Action:                               Block
"#;
    let eval4 = evaluate_profile_firewall(
        &parse_netsh_rules(sample_block_after),
        "ProtoDeck-WebDAV-5000",
        5000,
        Some(exe),
    );
    assert!(eval4.has_blocking_app_rule);

    // 5. Elevated .cmd script uses ONLY netsh.exe (zero powershell), deletes old app rules, sets edge=yes remoteip=any profile=any
    let mut ftp_profile = ServerProfile::default();
    ftp_profile.name = "FTP Test".into();
    ftp_profile.protocol = ProtocolKind::Ftp;
    ftp_profile.port = 2121;
    ftp_profile.ftp_passive_start = 50000;
    ftp_profile.ftp_passive_end = 50050;
    let log_path = std::path::Path::new(r"C:\Temp\fw.log");
    let script = build_firewall_cmd_script(&ftp_profile, Some(exe), log_path);
    assert!(script.contains("netsh.exe"));
    assert!(script.contains("delete rule name=all program=\"C:\\Apps\\protodeck.exe\""));
    assert!(script.contains("remoteip=any"));
    assert!(script.contains("profile=any"));
    assert!(script.contains("edge=yes"));
    assert!(script.contains("localport=2121,50000-50050"));
    assert!(!script.to_ascii_lowercase().contains("powershell"));
}

#[tokio::test]
async fn test_dufs_style_webdav_no_auth_json_and_crud() {
    let tmp = TempDir::new().unwrap();
    let inbox_dir = tmp.path().join("inbox");
    fs::create_dir_all(&inbox_dir).unwrap();

    let crypto = ConfigCrypto::from_key([9u8; 32]);
    let security = SecurityGuard::new(SecurityConfig::default(), crypto);
    let telemetry = TelemetryHub::new();
    let manager = ServerManager::new(security, telemetry, tmp.path().to_path_buf());

    let user = UserAccount {
        id: "u1".into(),
        username: "dufs_guest".into(),
        password_hash: hash_password("unused").unwrap(),
        digest_ha1_enc: None,
        ssh_public_keys: vec![],
        enabled: true,
        mounts: vec![VirtualMount {
            virtual_path: "/inbox".into(),
            host_path: inbox_dir.to_string_lossy().into(),
            permission: MountPermission::ReadWrite,
        }],
    };

    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let port = find_free_port(lo, 16000).unwrap();
    let profile = ServerProfile {
        id: "p_dufs".into(),
        name: "Dufs Mode".into(),
        protocol: ProtocolKind::WebDav,
        bind_ip: "127.0.0.1".into(),
        port,
        allowed_users: vec!["u1".into()],
        webdav_auth_mode: WebDavAuthMode::NoAuth,
        enable_browser_ui: true,
        ..ServerProfile::default()
    };

    manager.start_profile(profile, vec![user]).await.unwrap();
    let base = format!("http://127.0.0.1:{}", port);
    let client = reqwest::Client::new();

    // No-Auth GET / and GET /inbox return 200 HTML immediately without 401!
    let r_root = client
        .get(format!("{}/", base))
        .header("Accept", "text/html")
        .send()
        .await
        .unwrap();
    assert_eq!(r_root.status(), 200);
    assert!(r_root.text().await.unwrap().contains("ProtoDeck Dufs-Style WebDAV File Manager"));

    let r_inbox = client
        .get(format!("{}/inbox", base))
        .header("Accept", "text/html")
        .send()
        .await
        .unwrap();
    assert_eq!(r_inbox.status(), 200);

    // MKCOL /inbox/sub
    let mkcol = client
        .request(reqwest::Method::from_bytes(b"MKCOL").unwrap(), format!("{}/inbox/sub", base))
        .send()
        .await
        .unwrap();
    assert_eq!(mkcol.status(), 201);

    // PUT /inbox/sub/a.txt
    let put = client
        .put(format!("{}/inbox/sub/a.txt", base))
        .body("hello dufs")
        .send()
        .await
        .unwrap();
    assert!(put.status().is_success());

    // ?json directory listing
    let jresp = client
        .get(format!("{}/inbox/sub?json", base))
        .send()
        .await
        .unwrap();
    assert_eq!(jresp.status(), 200);
    let jval: serde_json::Value = serde_json::from_str(&jresp.text().await.unwrap()).unwrap();
    assert_eq!(jval["path"], "/inbox/sub");
    assert_eq!(jval["can_upload"], true);
    assert_eq!(jval["can_delete"], true);
    assert_eq!(jval["entries"][0]["name"], "a.txt");

    // MOVE /inbox/sub/a.txt -> /inbox/sub/b.txt
    let mv = client
        .request(reqwest::Method::from_bytes(b"MOVE").unwrap(), format!("{}/inbox/sub/a.txt", base))
        .header("Destination", format!("{}/inbox/sub/b.txt", base))
        .header("Overwrite", "T")
        .send()
        .await
        .unwrap();
    assert!(mv.status().is_success(), "MOVE status: {}", mv.status());

    // GET /inbox/sub/b.txt
    let get_b = client
        .get(format!("{}/inbox/sub/b.txt", base))
        .send()
        .await
        .unwrap();
    assert_eq!(get_b.status(), 200);
    assert_eq!(get_b.text().await.unwrap(), "hello dufs");

    // DELETE /inbox/sub/b.txt
    let del = client
        .delete(format!("{}/inbox/sub/b.txt", base))
        .send()
        .await
        .unwrap();
    assert!(del.status().is_success());
    assert!(!inbox_dir.join("sub").join("b.txt").exists());

    manager.stop_all().await;
}

#[test]
fn test_github_updater_parsers_and_swap_script() {
    use protodeck::network::updater::{
        build_windows_swap_script, is_newer_version, parse_cargo_toml_version,
        parse_sha256sums_for_exe,
    };

    let sample_toml = r#"
[package]
name = "protodeck"
version = "1.0.5"
edition = "2021"

[dependencies]
tokio = { version = "1.44" }
"#;
    assert_eq!(parse_cargo_toml_version(sample_toml).as_deref(), Some("1.0.5"));

    assert!(is_newer_version("1.0.4", "1.0.5"));
    assert!(is_newer_version("1.0.9", "v1.1.0"));
    assert!(!is_newer_version("1.0.4", "1.0.4"));
    assert!(!is_newer_version("1.2.0", "1.1.9"));

    let sums = "ea08722626bb5670b5763ae3b54ef775f24a53c8a16dec0a26d7d59ad30399f1  protodeck.exe\n";
    assert_eq!(
        parse_sha256sums_for_exe(sums).as_deref(),
        Some("ea08722626bb5670b5763ae3b54ef775f24a53c8a16dec0a26d7d59ad30399f1")
    );

    let script = build_windows_swap_script(
        4242,
        std::path::Path::new(r"C:\Tools\protodeck.exe.new"),
        std::path::Path::new(r"C:\Tools\protodeck.exe"),
        "1.0.7",
    );
    assert!(script.contains("\r\n"));
    assert!(script.contains("PID=4242"));
    assert!(script.contains(r#"move /Y "%STAGED%" "%TARGET%""#));
    assert!(script.contains("DisplayVersion"));
    assert!(script.contains("1.0.7"));
    assert!(script.contains(r#"start "" "%TARGET%""#));
    assert!(script.contains(r#"del "%~f0""#));
}

#[test]
fn test_master_password_config_and_verify() {
    let dir = tempfile::tempdir().unwrap();
    let store = ConfigStore::in_dir(dir.path().to_path_buf()).unwrap();
    let mut cfg = store.load_or_init().unwrap();
    assert!(!cfg.general.master_password_enabled);
    assert!(cfg.general.auto_check_updates);
    assert!(!cfg.general.auto_install_updates);
    assert_eq!(cfg.general.log_retention_minutes, 60);

    let hash = hash_password("kantor-rahasia-2026").unwrap();
    cfg.general.master_password_enabled = true;
    cfg.general.master_password_hash = Some(hash);
    cfg.general.auto_install_updates = true;
    cfg.general.log_retention_minutes = 30;
    store.save(&cfg).unwrap();

    let reloaded = store.load_or_init().unwrap();
    assert!(reloaded.general.master_password_enabled);
    assert!(reloaded.general.auto_install_updates);
    assert_eq!(reloaded.general.log_retention_minutes, 30);
    let stored_hash = reloaded.general.master_password_hash.as_deref().unwrap();
    assert!(verify_password("kantor-rahasia-2026", stored_hash));
    assert!(!verify_password("salah-password", stored_hash));
}

#[test]
fn test_telemetry_recent_clients_history_and_kick_all() {
    use protodeck::core::telemetry::SessionStatus;
    use tokio_util::sync::CancellationToken;

    let hub = TelemetryHub::new();
    let cancel1 = CancellationToken::new();
    let g1 = hub.register_session(
        "p_webdav".to_string(),
        ProtocolKind::WebDav,
        "192.168.110.55".parse().unwrap(),
        "admin".to_string(),
        cancel1.clone(),
    );
    g1.set_activity(SessionStatus::Uploading, Some("/inbox/photo.jpg".into()));
    g1.add_upload(1024 * 512);
    g1.add_download(1024 * 64);

    let snap = hub.snapshot();
    assert_eq!(snap.active_connections, 1);
    assert_eq!(snap.total_up_bytes, 1024 * 512);
    assert_eq!(snap.total_down_bytes, 1024 * 64);
    assert_eq!(snap.speed_history.len(), 60);
    assert_eq!(snap.recent_clients.len(), 1);
    assert_eq!(
        snap.recent_clients[0].last_file.as_deref(),
        Some("/inbox/photo.jpg")
    );

    // Dropping SessionGuard removes active session, while recent_clients preserves 5-min history
    drop(g1);
    let snap2 = hub.snapshot();
    assert_eq!(snap2.active_connections, 0);
    assert_eq!(snap2.recent_clients.len(), 1);

    // Kick all cancels active tokens
    let cancel2 = CancellationToken::new();
    let _g2 = hub.register_session(
        "p_sftp".to_string(),
        ProtocolKind::Sftp,
        "192.168.114.20".parse().unwrap(),
        "admin".to_string(),
        cancel2.clone(),
    );
    assert_eq!(hub.kick_all_sessions(), 1);
    assert!(cancel2.is_cancelled());
    hub.clear_recent_clients();
    assert!(hub.snapshot().recent_clients.is_empty());
}

#[test]
fn test_vfs_direct_root_and_multi_drive_mounts() {
    use protodeck::core::vfs::normalize_host_root;

    // Bare Windows drive letter normalized to D:\
    assert_eq!(normalize_host_root("D:"), std::path::PathBuf::from("D:\\"));
    assert_eq!(normalize_host_root("E:\\"), std::path::PathBuf::from("E:\\"));

    let drive_d = tempfile::tempdir().unwrap();
    let drive_e = tempfile::tempdir().unwrap();
    std::fs::write(drive_d.path().join("scan_d.pdf"), b"pdf-d").unwrap();
    std::fs::write(drive_e.path().join("arsip_e.txt"), b"txt-e").unwrap();

    // Case A: Direct root '/' mount + second named mount '/drive-e' simultaneously
    let vfs = VirtualFileSystem::new(&[
        VirtualMount {
            virtual_path: "/".to_string(),
            host_path: drive_d.path().to_string_lossy().to_string(),
            permission: MountPermission::ReadWrite,
        },
        VirtualMount {
            virtual_path: "/drive-e".to_string(),
            host_path: drive_e.path().to_string_lossy().to_string(),
            permission: MountPermission::ReadWrite,
        },
    ]);

    let root_entries = vfs.list_dir("/").unwrap();
    assert!(root_entries.iter().any(|e| e.name == "scan_d.pdf" && e.virtual_path == "/scan_d.pdf"));
    assert!(root_entries.iter().any(|e| e.name == "drive-e" && e.is_dir && e.virtual_path == "/drive-e"));

    // Can create folder directly in '/' without needing '/inbox'
    vfs.create_dir("/folder_langsung").unwrap();
    assert!(drive_d.path().join("folder_langsung").is_dir());

    // Can also access & write to second drive '/drive-e'
    let e_entries = vfs.list_dir("/drive-e").unwrap();
    assert!(e_entries.iter().any(|e| e.name == "arsip_e.txt"));
    vfs.create_dir("/drive-e/baru").unwrap();
    assert!(drive_e.path().join("baru").is_dir());

    // Case B: Two named drives '/drive-d' and '/drive-e' side-by-side
    let vfs2 = VirtualFileSystem::new(&[
        VirtualMount {
            virtual_path: "/drive-d".to_string(),
            host_path: drive_d.path().to_string_lossy().to_string(),
            permission: MountPermission::ReadWrite,
        },
        VirtualMount {
            virtual_path: "/drive-e".to_string(),
            host_path: drive_e.path().to_string_lossy().to_string(),
            permission: MountPermission::ReadOnly,
        },
    ]);
    let vroot = vfs2.list_dir("/").unwrap();
    assert_eq!(vroot.len(), 2);
    assert!(vfs2.list_dir("/drive-d").unwrap().iter().any(|e| e.name == "scan_d.pdf"));
    assert!(vfs2.list_dir("/drive-e").unwrap().iter().any(|e| e.name == "arsip_e.txt"));
}

#[test]
fn test_windows_startup_command_and_extractor() {
    use protodeck::network::firewall::{
        build_windows_startup_command, extract_exe_from_startup_cmd, WindowsStartupStatus,
    };

    // Extended \\?\ prefix must be stripped; --minimized added only when start_minimized == true
    let ext_path = std::path::Path::new(r"\\?\C:\Users\Elzerl\AppData\Local\Programs\ProtoDeck\protodeck.exe");
    let cmd_visible = build_windows_startup_command(ext_path, false);
    assert_eq!(
        cmd_visible,
        r#""C:\Users\Elzerl\AppData\Local\Programs\ProtoDeck\protodeck.exe""#
    );

    let cmd_min = build_windows_startup_command(ext_path, true);
    assert_eq!(
        cmd_min,
        r#""C:\Users\Elzerl\AppData\Local\Programs\ProtoDeck\protodeck.exe" --minimized"#
    );

    assert_eq!(
        extract_exe_from_startup_cmd(&cmd_min),
        r"C:\Users\Elzerl\AppData\Local\Programs\ProtoDeck\protodeck.exe"
    );
    assert_eq!(
        extract_exe_from_startup_cmd(r"C:\Apps\protodeck.exe --minimized"),
        r"C:\Apps\protodeck.exe"
    );

    // Verify summary wording for Windows 11 Task Manager disabled state
    let st_disabled = WindowsStartupStatus {
        supported: true,
        registered: true,
        command: Some(cmd_min.clone()),
        path_matches_current_exe: true,
        disabled_by_task_manager: true,
    };
    assert!(st_disabled.summary().contains("Task Manager"));

    let st_ok = WindowsStartupStatus {
        supported: true,
        registered: true,
        command: Some(cmd_visible),
        path_matches_current_exe: true,
        disabled_by_task_manager: false,
    };
    assert!(st_ok.summary().contains("Aktif di Windows Startup"));
}
