pub mod event;

pub use event::Event;

use anyhow::Result;
use libbpf_rs::RingBufferBuilder;

mod execsnoop {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/bpf/execsnoop.skel.rs"
    ));
}

pub type ExecsnoopSkelBuilder = execsnoop::ExecsnoopSkelBuilder;
pub type ExecsnoopSkel = execsnoop::ExecsnoopSkel<'static>;
pub type OpenExecsnoopSkel = execsnoop::OpenExecsnoopSkel<'static>;

pub fn create_ring_buffer<F>(
    skel: &ExecsnoopSkel,
    callback: F,
) -> Result<libbpf_rs::RingBuffer<'static>>
where
    F: FnMut(&[u8]) -> i32 + 'static,
{
    let mut builder = RingBufferBuilder::new();
    builder.add(&skel.maps.events, callback)?;
    Ok(builder.build()?)
}
