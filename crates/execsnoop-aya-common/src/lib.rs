pub const COMM_LEN: usize = 16;
pub const ARGS_LEN: usize = 192;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Event {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub comm: [u8; COMM_LEN],
    pub args: [u8; ARGS_LEN],
}
