use std::env;
use std::ffi::OsStr;
use std::path::PathBuf;

use libbpf_cargo::SkeletonBuilder;

fn main() {
    let manifest =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set"));

    let arch = env::var("CARGO_CFG_TARGET_ARCH").expect("CARGO_CFG_TARGET_ARCH must be set");

    let comm_len = env::var("EXECSNOOP_COMM_LEN")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(16);
    let args_len = env::var("EXECSNOOP_ARGS_LEN")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(64);

    let profiles = ["base", "user", "comm", "comm_user", "args", "full"];

    for profile in profiles {
        let src = format!("src/bpf/profiles/{}.bpf.c", profile);
        let out = manifest
            .join("src")
            .join("bpf")
            .join("skels")
            .join(format!("{}.skel.rs", profile));

        if let Some(parent) = out.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }

        SkeletonBuilder::new()
            .source(&src)
            .clang_args([
                OsStr::new("-I"),
                vmlinux::include_path_root().join(&arch).as_os_str(),
                OsStr::new(&format!("-DCONFIG_COMM_LEN={}", comm_len)),
                OsStr::new(&format!("-DCONFIG_ARGS_LEN={}", args_len)),
            ])
            .build_and_generate(&out)
            .unwrap();

        println!("cargo:rerun-if-changed={}", src);
    }

    println!("cargo:rerun-if-changed=src/bpf/common.h");
    println!("cargo:rerun-if-env-changed=EXECSNOOP_COMM_LEN");
    println!("cargo:rerun-if-env-changed=EXECSNOOP_ARGS_LEN");
}
