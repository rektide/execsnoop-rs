pub mod event;
mod skel;

pub use event::Event;
pub use skel::ExecsnoopSkelBuilder;

use std::mem::MaybeUninit;
use std::time::Duration;

use anyhow::Result;
use libbpf_rs::PerfBufferBuilder;
pub use libbpf_rs::skel::Skel;
pub use libbpf_rs::skel::SkelBuilder;

mod execsnoop {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/bpf/execsnoop.skel.rs"
    ));
}

pub use execsnoop::types::event as bpf_event;

pub struct Execsnoop {
    skel: execsnoop::ExecsnoopSkel<'static>,
}

impl Execsnoop {
    pub fn builder() -> ExecsnoopSkelBuilder {
        execsnoop::ExecsnoopSkelBuilder::default()
    }

    pub fn open() -> Result<OpenExecsnoop> {
        let mut skel_builder = Self::builder();
        let mut open_object = MaybeUninit::uninit();
        let skel = skel_builder.open(&mut open_object)?;
        Ok(OpenExecsnoop { skel })
    }

    pub fn attach(&mut self) -> Result<()> {
        self.skel.attach()?;
        Ok(())
    }

    pub fn poll(&self, perf: &libbpf_rs::PerfBuffer, timeout: Duration) -> Result<()> {
        perf.poll(timeout)?;
        Ok(())
    }

    pub fn maps(&self) -> &execsnoop::Maps {
        &self.skel.maps
    }
}

pub struct OpenExecsnoop {
    skel: execsnoop::OpenExecsnoopSkel<'static>,
}

impl OpenExecsnoop {
    pub fn load(self) -> Result<Execsnoop> {
        let skel = self.skel.load()?;
        Ok(Execsnoop { skel })
    }

    pub fn rodata_mut(&mut self) -> &mut execsnoop::types::rodata {
        self.sel.maps.rodata_data.as_deref_mut().expect("rodata not mapped")
    }
}

pub fn create_perf_buffer<F>(
    skel: &execsnoop::ExecsnoopSkel<'static>,
    sample_cb: F,
) -> Result<libbpf_rs::PerfBuffer>
where
    F: Fn(i32, &[u8]) + 'static,
{
    let perf = PerfBufferBuilder::new(&skel.maps.events)
        .sample_cb(sample_cb)
        .build()?;
    Ok(perf)
}
