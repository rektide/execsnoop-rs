#![no_std]

pub const COMM_LEN: usize = 16;
pub const ARGS_LEN: usize = 192;

const ZERO_COMM: [u8; COMM_LEN] = [0u8; COMM_LEN];
const ZERO_ARGS: [u8; ARGS_LEN] = [0u8; ARGS_LEN];

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Event {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub comm: [u8; COMM_LEN],
    pub args: [u8; ARGS_LEN],
}

impl Default for Event {
    fn default() -> Self {
        Self {
            pid: 0,
            ppid: 0,
            uid: 0,
            gid: 0,
            comm: ZERO_COMM,
            args: ZERO_ARGS,
        }
    }
}
