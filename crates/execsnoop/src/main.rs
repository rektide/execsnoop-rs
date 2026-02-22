use std::io::{self, Write};
use std::time::Duration;

use anyhow::Result;
use clap::Parser;
use execsnoop_core_any::{AnyBackend, Backend};

#[derive(Parser)]
#[command(name = "execsnoop")]
#[command(about = "Trace exec() syscalls")]
struct Args {
    #[arg(long, default_value = "libbpf")]
    backend: String,

    #[arg(long, default_value = "4194304")]
    memlock: u64,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt::init();
    let args = Args::parse();

    let mut backend = if args.backend == "aya" {
        AnyBackend::aya_with_memlock(args.memlock)
    } else {
        AnyBackend::from_name(&args.backend)
    }
    .map_err(|e| anyhow::anyhow!("{}", e))?;

    backend.attach().map_err(|e| anyhow::anyhow!("{}", e))?;

    tracing::info!(
        "Tracing exec() calls with {} backend. Press Ctrl-C to stop.",
        args.backend
    );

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
