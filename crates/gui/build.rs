//! Gives the Windows program its icon and version.

use std::path::Path;
use std::process::Command;
use std::{env, fs};

fn main() {
    println!("cargo:rerun-if-changed=icon.ico");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let version = env::var("CARGO_PKG_VERSION").unwrap_or_default();
    let numbers = version.split(['.', '-']).take(3).chain(["0"]).collect::<Vec<_>>().join(",");
    let out = env::var("OUT_DIR").expect("cargo sets this");
    let script = Path::new(&out).join("netfence.rc");
    let text = format!(
        "1 ICON \"icon.ico\"\n1 VERSIONINFO\nFILEVERSION {numbers}\nPRODUCTVERSION {numbers}\nBEGIN\n\
         BLOCK \"StringFileInfo\" BEGIN BLOCK \"040904b0\" BEGIN\nVALUE \"ProductName\", \"Netfence\"\n\
         VALUE \"FileDescription\", \"Netfence\"\nVALUE \"FileVersion\", \"{version}\"\n\
         VALUE \"ProductVersion\", \"{version}\"\nEND END\n\
         BLOCK \"VarFileInfo\" BEGIN VALUE \"Translation\", 0x409, 1200 END\nEND\n"
    );
    fs::write(&script, text).expect("the build directory is writable");
    let object = Path::new(&out).join("netfence.res.o");
    let tool = "x86_64-w64-mingw32-windres";
    match Command::new(tool).arg("-i").arg(&script).arg("-o").arg(&object).status() {
        Ok(status) if status.success() => println!("cargo:rustc-link-arg-bins={}", object.display()),
        _ => println!("cargo:warning={tool} did not work, so the program gets no icon"),
    }
}
