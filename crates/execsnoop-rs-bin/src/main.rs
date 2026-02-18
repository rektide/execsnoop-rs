use std::io::{self, Write};
use std::mem::MaybeUninit;
use std::time::Duration;

use anyhow::Result;
use execsnoop_rs::{create_ring_buffer, Event, ExecsnoopSkelBuilder};
use libbpf_rs::skel::{OpenSkel, Skel, SkelBuilder};
use serde::Serialize;

#[derive(Serialize)]
struct JsonEvent {
    pid: i32,
    ppid: i32,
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
            comm: event.comm_str().to_string(),
            args: event.args_str().to_string(),
        }
    }
}

fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    let skel_builder = ExecsnoopSkelBuilder::default();
    let open_object = Box::leak(Box::new(MaybeUninit::<libbpf_rs::OpenObject>::uninit()));
    let open_skel = skel_builder.open(open_object)?;
    let mut skel = open_skel.load()?;
    skel.attach()?;

    tracing::info!("Tracing exec() calls. Press Ctrl-C to stop.");

    let ring = create_ring_buffer(&skel, |data: &[u8]| {
        let mut event = Event::default();
        if plain::copy_from_bytes(&mut event, data).is_err() {
            return 0;
        }

        let json_event = JsonEvent::from(&event);
        if let Ok(line) = serde_json::to_string(&json_event) {
            let stdout = io::stdout();
            let mut handle = stdout.lock();
            let _ = writeln!(handle, "{}", line);
            let _ = handle.flush();
        }
        0
    })?;

    loop {
        ring.poll(Duration::from_millis(100))?;
    }
}
