use std::path::PathBuf;

fn main() -> aya_build::Result<()> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let ebpf_dir = manifest_dir.join("../execsnoop-aya-ebpf");

    println!("cargo:rerun-if-changed={}", ebpf_dir.display());

    aya_build::build_ebpf(
        [aya_build::Package {
            name: "execsnoop-aya-ebpf",
            root_dir: ebpf_dir.to_str().unwrap(),
            no_default_features: false,
            features: &[],
        }],
        aya_build::Toolchain::Nightly,
    )?;

    Ok(())
}
