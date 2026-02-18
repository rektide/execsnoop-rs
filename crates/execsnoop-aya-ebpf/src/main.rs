#![no_main]
#![no_std]

use aya_ebpf::{
    helpers::{bpf_get_current_pid_tgid, bpf_get_current_uid_gid},
    macros::tracepoint,
    programs::TracePointContext,
};
use execsnoop_aya_common::{Event, ARGS_LEN, COMM_LEN};

#[tracepoint(category = "sched", name = "sched_process_exec")]
pub fn sched_process_exec(ctx: TracePointContext) -> u32 {
    match unsafe { try_sched_process_exec(ctx) } {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

unsafe fn try_sched_process_exec(ctx: TracePointContext) -> Result<u32, u32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let uid_gid = bpf_get_current_uid_gid();

    let mut event = Event {
        pid: (pid_tgid >> 32) as u32,
        ppid: 0,
        uid: uid_gid as u32,
        gid: (uid_gid >> 32) as u32,
        comm: [0u8; COMM_LEN],
        args: [0u8; ARGS_LEN],
    };

    match aya_ebpf::helpers::bpf_get_current_comm() {
        Ok(comm) => {
            event.comm[..comm.len()].copy_from_slice(&comm);
        }
        Err(_) => {}
    }

    aya_ebpf::maps::PerfEventArray::output(unsafe { &EVENTS }, &ctx, &event, 0);

    Ok(0)
}

#[aya_ebpf::map(name = "EVENTS")]
static mut EVENTS: aya_ebpf::maps::PerfEventArray<Event> = aya_ebpf::maps::PerfEventArray::new(0);

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
