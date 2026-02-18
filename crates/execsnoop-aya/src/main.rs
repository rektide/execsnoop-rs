use std::io::{self, Write};

use anyhow::Result;
use aya::maps::perf::PerfEventArray;
use aya::programs::TracePoint;
use aya::{include_bytes_aligned, Ebpf};
use clap::Parser;
use execsnoop_aya_common::Event;
use serde::Serialize;

#[derive(Serialize)]
struct JsonEvent {
    pid: u32,
    ppid: u32,
    uid: u32,
    gid: u32,
    comm: String,
    args: String,
}

impl From<&Event> for JsonEvent {
    fn from(event: &Event) -> Self {
        Self {
            pid: event.pid,
            ppid: event.ppid,
            uid: event.uid,
            gid: event.gid,
            comm: event
                .comm
                .iter()
                .take_while(|&&c| c != 0)
                .map(|&c| c as char)
                .collect(),
            args: event
                .args
                .iter()
                .take_while(|&&c| c != 0)
                .map(|&c| c as char)
                .collect(),
        }
    }
}

#[derive(Parser)]
#[command(name = "execsnoop-aya")]
#[command(about = "execsnoop using aya (pure Rust BPF)")]
struct Args {}

fn handle_event(data: &[u8]) {
    if data.len() < std::mem::size_of::<Event>() {
        return;
    }
    let event: Event = unsafe { std::ptr::read(data.as_ptr() as *const _) };

    let json_event = JsonEvent::from(&event);
    if let Ok(line) = serde_json::to_string(&json_event) {
        let stdout = io::stdout();
        let mut handle = stdout.lock();
        let _ = writeln!(handle, "{}", line);
        let _ = handle.flush();
    }
}

fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    let _args = Args::parse();

    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        tracing::debug!("remove limit on locked memory failed, ret is: {ret}");
    }

    let mut ebpf = Ebpf::load(include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/execsnoop-aya-ebpf"
    )))?;

    let program: &mut TracePoint = ebpf.program_mut("sched_process_exec").unwrap().try_into()?;
    program.load()?;
    program.attach("sched", "sched_process_exec")?;

    tracing::info!("Tracing exec() calls. Press Ctrl-C to stop.");

    let perf_array: PerfEventArray<_> = ebpf.map("EVENTS").unwrap().try_into()?;
    let mut perf_reader = perf_array.open(0, None)?;
    let mut buffers = vec![[0u8; 4096]; 8];

    loop {
        let events = perf_reader.read_events(&mut buffers)?;
        for i in 0..events.read {
            handle_event(&buffers[i]);
        }
    }
}
