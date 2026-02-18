use std::io::{self, Write};
use std::time::Duration;

use anyhow::Result;
use clap::Parser;
use execsnoop_aya::{AyaBackend, Backend};

#[derive(Parser)]
#[command(name = "execsnoop-aya")]
#[command(about = "execsnoop using aya (pure Rust BPF)")]
struct Args {}

fn main() -> Result<(), execsnoop_aya::Error> {
    tracing_subscriber::fmt::init();
    let _args = Args::parse();

    let mut backend = AyaBackend::new()?;
    backend.attach()?;

    tracing::info!("Tracing exec() calls. Press Ctrl-C to stop.");

    loop {
        for event in backend.poll(Duration::from_millis(100))? {
            let json = serde_json::to_string(&event)
                .map_err(|e| execsnoop_aya::Error(anyhow::anyhow!(e.to_string())))?;
            let stdout = io::stdout();
            let mut handle = stdout.lock();
            let _ = writeln!(handle, "{}", json);
            let _ = handle.flush();
        }
    }
}
