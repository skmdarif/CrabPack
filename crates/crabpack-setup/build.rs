use flate2::Compression;
use flate2::write::GzEncoder;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

fn compress_asset(src: &Path, dst: &Path) -> bool {
    let Ok(bytes) = std::fs::read(src) else {
        return false;
    };
    let Ok(out) = File::create(dst) else {
        return false;
    };
    let mut enc = GzEncoder::new(out, Compression::best());
    enc.write_all(&bytes).is_ok() && enc.finish().is_ok()
}

fn main() {
    println!("cargo:rustc-check-cfg=cfg(has_embedded_bins)");
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let ws_root = manifest_dir.parent().unwrap().parent().unwrap();
    let release_dir = ws_root.join("target").join("release");

    let ui_src = release_dir.join("crabpack-ui.exe");
    let cli_src = release_dir.join("crabpack.exe");
    println!("cargo:rerun-if-changed={}", ui_src.display());
    println!("cargo:rerun-if-changed={}", cli_src.display());

    if ui_src.is_file()
        && cli_src.is_file()
        && compress_asset(&ui_src, &out_dir.join("crabpack-ui.exe.gz"))
        && compress_asset(&cli_src, &out_dir.join("crabpack.exe.gz"))
    {
        println!("cargo:rustc-cfg=has_embedded_bins");
    }

    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        let rc_path = ws_root.join("crates/crabpack-ui/assets/app.rc");
        let ico_path = ws_root.join("crates/crabpack-ui/assets/crabpack.ico");
        println!("cargo:rerun-if-changed={}", rc_path.display());
        println!("cargo:rerun-if-changed={}", ico_path.display());
        let res = out_dir.join("setup.res");
        if let Ok(status) = Command::new("rc.exe")
            .args(["/nologo", "/fo"])
            .arg(&res)
            .arg(&rc_path)
            .status()
            && status.success()
        {
            println!("cargo:rustc-link-arg-bins={}", res.display());
        }
    }
}
