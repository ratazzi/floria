//! Compile the CryptoKit shim into a static library and link the Swift runtime. Only macOS
//! targets build the shim; other targets get the pure-Rust stub in `src/ffi.rs`.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

const SHIM: &str = "swift/SecureEnclaveShim.swift";
const DEPLOYMENT_TARGET: &str = "13.0";

fn main() {
    println!("cargo:rerun-if-changed={SHIM}");
    println!("cargo:rerun-if-env-changed=DEVELOPER_DIR");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let arch = match env::var("CARGO_CFG_TARGET_ARCH")
        .expect("target arch")
        .as_str()
    {
        "aarch64" => "arm64",
        other => other,
    }
    .to_string();
    let target = format!("{arch}-apple-macosx{DEPLOYMENT_TARGET}");
    let library = out_dir.join("libfloria_se_shim.a");

    let status = Command::new("xcrun")
        .args([
            "swiftc",
            "-emit-library",
            "-static",
            "-parse-as-library",
            "-O",
        ])
        .args(["-module-name", "FloriaSeShim", "-target", &target])
        .arg("-o")
        .arg(&library)
        .arg(SHIM)
        .status()
        .expect("run xcrun swiftc (Xcode or Command Line Tools required)");
    assert!(status.success(), "compiling {SHIM} failed");

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=floria_se_shim");
    for framework in ["Foundation", "CryptoKit", "LocalAuthentication", "Security"] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }

    // The static archive autolinks swiftCore and friends; point the linker at the SDK's stubs and
    // the toolchain's compatibility shims, and load the OS copy of the runtime at run time.
    let sdk = xcrun(&["--sdk", "macosx", "--show-sdk-path"]);
    println!("cargo:rustc-link-search=native={sdk}/usr/lib/swift");
    let swiftc = PathBuf::from(xcrun(&["--find", "swiftc"]));
    let toolchain_lib = swiftc
        .parent()
        .and_then(Path::parent)
        .expect("swiftc lives in <toolchain>/usr/bin")
        .join("lib/swift/macosx");
    println!("cargo:rustc-link-search=native={}", toolchain_lib.display());
    println!("cargo:rustc-link-arg=-Wl,-rpath,/usr/lib/swift");
}

fn xcrun(args: &[&str]) -> String {
    let output = Command::new("xcrun")
        .args(args)
        .output()
        .expect("run xcrun");
    assert!(output.status.success(), "xcrun {args:?} failed");
    String::from_utf8(output.stdout)
        .expect("utf-8 xcrun output")
        .trim()
        .to_string()
}
