pub mod event;

pub use event::Event;

use anyhow::Result;
use libbpf_rs::PerfBufferBuilder;

mod execsnoop {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/bpf/execsnoop.skel.rs"
    ));
}

pub type ExecsnoopSkelBuilder = execsnoop::ExecsnoopSkelBuilder;
pub type ExecsnoopSkel = execsnoop::ExecsnoopSkel<'static>;
pub type OpenExecsnoopSkel = execsnoop::OpenExecsnoopSkel<'static>;

pub fn create_perf_buffer<F>(
    skel: &ExecsnoopSkel,
    sample_cb: F,
) -> Result<libbpf_rs::PerfBuffer<'static>>
where
    F: Fn(i32, &[u8]) + 'static,
{
    let perf = PerfBufferBuilder::new(&skel.maps.events)
        .sample_cb(sample_cb)
        .build()?;
    Ok(perf)
}
