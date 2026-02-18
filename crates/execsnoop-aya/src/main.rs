use std::io::{self, Write};

use anyhow::Result;
use aya::maps::perf::PerfEventArray;
use aya::programs::TracePoint;
use aya::util::online_cpus;
use aya::{include_bytes_aligned, Ebpf};
use bytes::BytesMut;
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
    let event: &Event = unsafe { &*(data.as_ptr() as *const Event) };

    let json_event = JsonEvent::from(event);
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

    let mut perf_array: PerfEventArray<_> = ebpf.map_mut("EVENTS").unwrap().try_into()?;

    let cpus = online_cpus().map_err(|(_, e)| anyhow::anyhow!("{}", e))?;
    let mut buffers = Vec::new();
    for cpu_id in cpus {
        let buf = perf_array.open(cpu_id, None)?;
        buffers.push(buf);
    }

    loop {
        for buf in &mut buffers {
            let mut out_bufs: [BytesMut; 8] =
                std::array::from_fn(|_| BytesMut::with_capacity(1024));
            let events = buf.read_events(&mut out_bufs)?;
            for data in out_bufs.iter().take(events.read) {
                handle_event(data);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}
