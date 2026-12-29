use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/app.rc");
    println!("cargo:rerun-if-changed=assets/crabpack.ico");

    if std::env::var_os("CARGO_CFG_WINDOWS").is_none() {
        return;
    }
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let res = out_dir.join("app.res");
    if let Ok(status) = Command::new("rc.exe")
        .args(["/nologo", "/fo"])
        .arg(&res)
        .arg("assets/app.rc")
        .status()
        && status.success()
    {
        println!("cargo:rustc-link-arg-bins={}", res.display());
    }
}
