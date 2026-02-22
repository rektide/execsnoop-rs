#![no_main]
#![no_std]
#![allow(non_upper_case_globals)]
#![allow(non_camel_case_types)]
#![allow(non_snake_case)]

mod bindings {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

use aya_ebpf::{
    btf_maps::RingBuf,
    helpers::{bpf_get_current_pid_tgid, bpf_get_current_task_btf, bpf_get_current_uid_gid},
    macros::{btf_map, tracepoint},
    programs::TracePointContext,
    EbpfContext,
};
use execsnoop_aya_common::{Event, ARGS_LEN, COMM_LEN};

const RING_BUF_SIZE: usize = 256 * 1024;

#[btf_map]
static EVENTS: RingBuf<Event, RING_BUF_SIZE> = RingBuf::new();

#[tracepoint]
fn sched_process_exec(ctx: TracePointContext) -> u32 {
    match unsafe { try_sched_process_exec(ctx) } {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

unsafe fn try_sched_process_exec(ctx: TracePointContext) -> Result<u32, u32> {
    let Some(mut entry) = EVENTS.reserve(0) else {
        return Ok(0);
    };

    let pid_tgid = bpf_get_current_pid_tgid();
    let uid_gid = bpf_get_current_uid_gid();

    let task = bpf_get_current_task_btf() as *mut bindings::task_struct;

    let ppid = (*task).real_parent.as_ref().map(|p| (*p).tgid).unwrap_or(0);

    let mut event = Event {
        pid: (pid_tgid >> 32) as u32,
        ppid: ppid as u32,
        uid: uid_gid as u32,
        gid: (uid_gid >> 32) as u32,
        comm: [0u8; COMM_LEN],
        args: [0u8; ARGS_LEN],
    };

    match aya_ebpf::helpers::bpf_get_current_comm() {
        Ok(comm) => {
            let len = comm.len().min(COMM_LEN);
            event.comm[..len].copy_from_slice(&comm[..len]);
        }
        Err(_) => {}
    }

    let _ = aya_ebpf::helpers::bpf_probe_read_user_str_bytes(
        ctx.as_ptr() as *const u8,
        &mut event.args,
    );

    entry.write(event);
    entry.submit(0);

    Ok(0)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
