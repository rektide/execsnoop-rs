use std::io::{self, Write};
use std::time::Duration;

use anyhow::Result;
use clap::Parser;
use execsnoop_core_backend::Backend;

#[derive(Parser)]
#[command(name = "execsnoop")]
#[command(about = "Trace exec() syscalls")]
struct Args {
    #[cfg(feature = "aya")]
    #[arg(long, default_value = "4194304")]
    memlock: u64,
}

#[cfg(feature = "libbpf")]
type BackendImpl = execsnoop_rs::LibbpfBackend;

#[cfg(feature = "aya")]
type BackendImpl = execsnoop_aya::AyaBackend;

fn main() -> Result<()> {
    tracing_subscriber::fmt::init();
    let _args = Args::parse();

    #[cfg(feature = "aya")]
    let mut backend =
        BackendImpl::new_with_memlock(_args.memlock).map_err(|e| anyhow::anyhow!("{}", e))?;

    #[cfg(feature = "libbpf")]
    let mut backend = BackendImpl::new().map_err(|e| anyhow::anyhow!("{}", e))?;

    backend.attach().map_err(|e| anyhow::anyhow!("{}", e))?;

    tracing::info!("Tracing exec() calls. Press Ctrl-C to stop.");

    loop {
        let events = backend
            .poll(Duration::from_millis(100))
            .map_err(|e| anyhow::anyhow!("{}", e))?;

        for event in events {
            let json = serde_json::to_string(&event)?;
            let stdout = io::stdout();
            let mut handle = stdout.lock();
            let _ = writeln!(handle, "{}", json);
            let _ = handle.flush();
        }
    }
}
