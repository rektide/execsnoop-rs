use std::path::PathBuf;

fn main() {
    let ebpf = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../execsnoop-aya-ebpf");
    println!("cargo:rerun-if-changed={}", ebpf.display());
}
