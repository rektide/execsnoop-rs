use std::io::{self, Write};
use std::time::Duration;

use anyhow::Result;
use clap::Parser;
use execsnoop_backend::Backend;

#[derive(Parser)]
#[command(name = "execsnoop")]
#[command(about = "Trace exec() syscalls")]
struct Args {
    #[cfg(feature = "any")]
    #[arg(long, default_value = "libbpf")]
    backend: String,

    #[cfg(any(feature = "any", feature = "aya"))]
    #[arg(long, default_value = "4194304")]
    memlock: u64,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt::init();
    let _args = Args::parse();

    #[cfg(feature = "any")]
    let mut backend = {
        use execsnoop_any::AnyBackend;
        if _args.backend == "aya" {
            AnyBackend::aya_with_memlock(_args.memlock)
        } else {
            AnyBackend::from_name(&_args.backend)
        }
        .map_err(|e| anyhow::anyhow!("{}", e))?
    };

    #[cfg(all(feature = "libbpf", not(feature = "any")))]
    let mut backend =
        execsnoop_libbpf_attempt::LibbpfBackend::new().map_err(|e| anyhow::anyhow!("{}", e))?;

    #[cfg(all(feature = "aya", not(feature = "any")))]
    let mut backend = execsnoop_aya_attempt::AyaBackend::new_with_memlock(_args.memlock)
        .map_err(|e| anyhow::anyhow!("{}", e))?;

    backend.attach().map_err(|e| anyhow::anyhow!("{}", e))?;

    #[cfg(feature = "any")]
    tracing::info!(
        "Tracing exec() calls with {} backend. Press Ctrl-C to stop.",
        _args.backend
    );

    #[cfg(all(feature = "libbpf", not(feature = "any")))]
    tracing::info!("Tracing exec() calls with libbpf backend. Press Ctrl-C to stop.");

    #[cfg(all(feature = "aya", not(feature = "any")))]
    tracing::info!("Tracing exec() calls with aya backend. Press Ctrl-C to stop.");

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
