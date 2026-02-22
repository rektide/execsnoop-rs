use std::mem::MaybeUninit;
use std::time::Duration;

use anyhow::anyhow;
use libbpf_rs::skel::{OpenSkel, Skel, SkelBuilder};
use libbpf_rs::OpenObject;

mod skels {
    pub mod full {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/bpf/skels/full.skel.rs"
        ));
    }
}

#[derive(Debug)]
pub struct Error(anyhow::Error);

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

impl From<libbpf_rs::Error> for Error {
    fn from(e: libbpf_rs::Error) -> Self {
        Error(anyhow::Error::msg(e.to_string()))
    }
}

pub use execsnoop_backend::{Backend, BackendError, Event, ARGS_LEN, COMM_LEN};

pub struct LibbpfBackend {
    skel: skels::full::FullSkel<'static>,
    ring: libbpf_rs::RingBuffer<'static>,
    events: std::sync::Arc<std::sync::Mutex<Vec<Event>>>,
}

impl Backend for LibbpfBackend {
    type Error = Error;

    fn new() -> Result<Self, Self::Error> {
        let skel_builder = skels::full::FullSkelBuilder::default();
        let open_object = Box::leak(Box::new(MaybeUninit::<OpenObject>::uninit()));
        let open_skel = skel_builder.open(open_object)?;
        let skel = open_skel.load()?;

        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let events_clone = events.clone();

        let mut builder = libbpf_rs::RingBufferBuilder::new();
        builder.add(&skel.maps.events, move |data| {
            if data.len() >= std::mem::size_of::<Event>() {
                let raw: &Event = unsafe { &*(data.as_ptr() as *const _) };
                if let Ok(mut ev) = events_clone.lock() {
                    ev.push(*raw);
                }
            }
            0
        })?;
        let ring = builder.build()?;

        Ok(Self { skel, ring, events })
    }

    fn attach(&mut self) -> Result<(), Self::Error> {
        self.skel.attach()?;
        Ok(())
    }

    fn poll(&mut self, timeout: Duration) -> Result<Vec<Event>, Self::Error> {
        self.ring.poll(timeout)?;
        let mut events = self
            .events
            .lock()
            .map_err(|e| Error(anyhow!("lock error: {}", e)))?;
        Ok(events.drain(..).collect())
    }
}
