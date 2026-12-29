use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/protodeck.rc");
    println!("cargo:rerun-if-changed=assets/protodeck.ico");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let rc_path = manifest_dir.join("assets").join("protodeck.rc");
    let assets_dir = manifest_dir.join("assets");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let out_obj = out_dir.join("protodeck_res.o");

    // Pick mingw windres for cross-compilation or native windres on Windows GNU toolchain.
    let windres = if Command::new("x86_64-w64-mingw32-windres")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        "x86_64-w64-mingw32-windres"
    } else {
        "windres"
    };

    let status = Command::new(windres)
        .args([
            "--input",
            rc_path.to_str().expect("valid rc path"),
            "--output",
            out_obj.to_str().expect("valid obj path"),
            "--output-format=coff",
            "--include-dir",
            assets_dir.to_str().expect("valid assets dir"),
        ])
        .status()
        .unwrap_or_else(|e| panic!("Failed to execute {}: {}", windres, e));

    assert!(
        status.success(),
        "{} failed compiling {} (status: {})",
        windres,
        rc_path.display(),
        status
    );

    // Link COFF resource object directly into the `protodeck` binary (not a static .a archive,
    // because GNU ld discards unreferenced .rsrc objects from .a archives).
    println!("cargo:rustc-link-arg-bin=protodeck={}", out_obj.display());
}
