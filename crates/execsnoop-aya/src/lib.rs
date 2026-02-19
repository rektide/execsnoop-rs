use std::time::Duration;

use aya::maps::ring_buf::RingBuf;
use aya::programs::TracePoint;
use aya::{include_bytes_aligned, Ebpf};

#[derive(Debug)]
pub struct Error(pub anyhow::Error);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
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

pub struct AyaBackend {
    ebpf: Ebpf,
    ring_buf: RingBuf<aya::maps::MapData>,
}

impl execsnoop_core_backend::Backend for AyaBackend {
    type Error = Error;

    fn new() -> Result<Self, Self::Error> {
        set_memlock_limit(libc::RLIM_INFINITY as u64);

        let mut ebpf = Ebpf::load(include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/execsnoop-aya-ebpf"
        )))?;

        let ring_buf = ebpf
            .take_map("EVENTS")
            .ok_or_else(|| Error(anyhow::anyhow!("EVENTS map not found")))?;
        let ring_buf = RingBuf::try_from(ring_buf)?;

        Ok(Self { ebpf, ring_buf })
    }

    fn attach(&mut self) -> Result<(), Self::Error> {
        let program: &mut TracePoint = self
            .ebpf
            .program_mut("sched_process_exec")
            .ok_or_else(|| Error(anyhow::anyhow!("program not found")))?
            .try_into()?;
        program.load()?;
        program.attach("sched", "sched_process_exec")?;
        Ok(())
    }

    fn poll(&mut self, _timeout: Duration) -> Result<Vec<Event>, Self::Error> {
        let mut events = Vec::new();
        while let Some(data) = self.ring_buf.next() {
            if data.len() >= std::mem::size_of::<Event>() {
                let event: &Event = unsafe { &*(data.as_ptr() as *const Event) };
                events.push(*event);
            }
        }
        Ok(events)
    }
}

pub use execsnoop_core_backend::{Backend, BackendError, Event, ARGS_LEN, COMM_LEN};

pub fn set_memlock_limit(limit: u64) {
    let rlim = libc::rlimit {
        rlim_cur: limit,
        rlim_max: limit,
    };
    unsafe {
        libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim);
    }
}

impl AyaBackend {
    pub fn new_with_memlock(limit: u64) -> Result<Self, Error> {
        set_memlock_limit(limit);

        let mut ebpf = Ebpf::load(include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/execsnoop-aya-ebpf"
        )))?;

        let ring_buf = ebpf
            .take_map("EVENTS")
            .ok_or_else(|| Error(anyhow::anyhow!("EVENTS map not found")))?;
        let ring_buf = RingBuf::try_from(ring_buf)?;

        Ok(Self { ebpf, ring_buf })
    }
}
