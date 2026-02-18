use std::mem::MaybeUninit;
use std::time::Duration;

use anyhow::anyhow;
pub use execsnoop_core::{Backend, Event};
use libbpf_rs::skel::{OpenSkel, Skel, SkelBuilder};
use libbpf_rs::OpenObject;

mod execsnoop {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/bpf/execsnoop.skel.rs"
    ));
}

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

impl From<libbpf_rs::Error> for Error {
    fn from(e: libbpf_rs::Error) -> Self {
        Error(anyhow::Error::msg(e.to_string()))
    }
}

pub struct LibbpfBackend {
    skel: execsnoop::ExecsnoopSkel<'static>,
    ring: libbpf_rs::RingBuffer<'static>,
    events: std::sync::Arc<std::sync::Mutex<Vec<Event>>>,
}

impl Backend for LibbpfBackend {
    type Error = Error;

    fn new() -> Result<Self, Self::Error> {
        let skel_builder = execsnoop::ExecsnoopSkelBuilder::default();
        let open_object = Box::leak(Box::new(MaybeUninit::<OpenObject>::uninit()));
        let open_skel = skel_builder.open(open_object)?;
        let mut skel = open_skel.load()?;
        skel.attach()?;

        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let events_clone = events.clone();

        let mut builder = libbpf_rs::RingBufferBuilder::new();
        builder.add(&skel.maps.events, move |data| {
            if data.len() >= std::mem::size_of::<execsnoop::types::event>() {
                let raw: &execsnoop::types::event = unsafe { &*(data.as_ptr() as *const _) };
                let event = Event {
                    pid: raw.pid,
                    ppid: raw.ppid,
                    uid: raw.uid,
                    gid: raw.gid,
                    comm: i8_to_u8_array(&raw.comm),
                    args: i8_to_u8_array(&raw.args),
                };
                if let Ok(mut ev) = events_clone.lock() {
                    ev.push(event);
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

fn i8_to_u8_array<const N: usize>(src: &[i8; N]) -> [u8; N] {
    let mut dst = [0u8; N];
    for (i, &b) in src.iter().enumerate() {
        dst[i] = b as u8;
    }
    dst
}

pub type ExecsnoopSkelBuilder = execsnoop::ExecsnoopSkelBuilder;
pub type ExecsnoopSkel = execsnoop::ExecsnoopSkel<'static>;
pub type OpenExecsnoopSkel = execsnoop::OpenExecsnoopSkel<'static>;

pub fn create_ring_buffer<F>(
    skel: &ExecsnoopSkel,
    callback: F,
) -> anyhow::Result<libbpf_rs::RingBuffer<'static>>
where
    F: FnMut(&[u8]) -> i32 + 'static,
{
    let mut builder = libbpf_rs::RingBufferBuilder::new();
    builder.add(&skel.maps.events, callback)?;
    Ok(builder.build()?)
}
