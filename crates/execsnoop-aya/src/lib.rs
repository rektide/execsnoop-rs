use std::time::Duration;

use aya::maps::perf::PerfEventArray;
use aya::programs::TracePoint;
use aya::util::online_cpus;
use aya::{include_bytes_aligned, Ebpf};
use bytes::BytesMut;
use execsnoop_core::{Backend, Event};

#[derive(Debug)]
pub struct Error(anyhow::Error);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.source()
    }
}

impl From<anyhow::Error> for Error {
    fn from(e: anyhow::Error) -> Self {
        Error(e)
    }
}

impl From<aya::EbpfError> for Error {
    fn from(e: aya::EbpfError) -> Self {
        Error(anyhow::Error::msg(e.to_string()))
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error(anyhow::Error::msg(e.to_string()))
    }
}

impl From<aya::maps::MapError> for Error {
    fn from(e: aya::maps::MapError) -> Self {
        Error(anyhow::Error::msg(e.to_string()))
    }
}

impl From<aya::programs::ProgramError> for Error {
    fn from(e: aya::programs::ProgramError) -> Self {
        Error(anyhow::Error::msg(e.to_string()))
    }
}

impl From<aya::maps::perf::PerfBufferError> for Error {
    fn from(e: aya::maps::perf::PerfBufferError) -> Self {
        Error(anyhow::Error::msg(e.to_string()))
    }
}

pub struct AyaBackend {
    _ebpf: Ebpf,
    buffers: Vec<aya::maps::perf::PerfEventArrayBuffer<aya::maps::MapData>>,
}

impl Backend for AyaBackend {
    type Error = Error;

    fn new() -> Result<Self, Self::Error> {
        let rlim = libc::rlimit {
            rlim_cur: libc::RLIM_INFINITY,
            rlim_max: libc::RLIM_INFINITY,
        };
        unsafe {
            libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim);
        }

        let mut ebpf = Ebpf::load(include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/execsnoop-aya-ebpf"
        )))?;

        let program: &mut TracePoint = ebpf
            .program_mut("sched_process_exec")
            .ok_or_else(|| Error(anyhow::anyhow!("program not found")))?
            .try_into()?;
        program.load()?;
        program.attach("sched", "sched_process_exec")?;

        let mut perf_array: PerfEventArray<_> = ebpf
            .take_map("EVENTS")
            .ok_or_else(|| Error(anyhow::anyhow!("EVENTS map not found")))?
            .try_into()?;

        let cpus = online_cpus().map_err(|(_, e)| Error(anyhow::anyhow!("{}", e)))?;
        let buffers: Vec<_> = cpus
            .iter()
            .map(|&cpu_id| perf_array.open(cpu_id, None))
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self {
            _ebpf: ebpf,
            buffers,
        })
    }

    fn attach(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }

    fn poll(&mut self, _timeout: Duration) -> Result<Vec<Event>, Self::Error> {
        let mut events = Vec::new();
        for buf in &mut self.buffers {
            let mut out_bufs: [BytesMut; 8] =
                std::array::from_fn(|_| BytesMut::with_capacity(1024));
            let result = buf.read_events(&mut out_bufs)?;
            for data in out_bufs.iter().take(result.read) {
                if data.len() >= std::mem::size_of::<Event>() {
                    let event: &Event = unsafe { &*(data.as_ptr() as *const Event) };
                    events.push(*event);
                }
            }
        }
        Ok(events)
    }
}

pub use execsnoop_aya_common::Event as RawEvent;
