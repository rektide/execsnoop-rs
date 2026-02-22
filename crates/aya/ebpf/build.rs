use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let bindings_path = out_dir.join("bindings.rs");

    if !bindings_path.exists() {
        let output = Command::new("aya-tool")
            .args(["generate", "task_struct"])
            .output()
            .expect("Failed to run aya-tool. Install with: cargo install --git https://github.com/aya-rs/aya aya-tool");

        if !output.status.success() {
            panic!(
                "aya-tool failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        fs::write(&bindings_path, output.stdout).expect("Failed to write bindings");
    }

    println!("cargo:rerun-if-changed=src/main.rs");
    println!("cargo:rerun-if-env-changed=BTF_PATH");
}
