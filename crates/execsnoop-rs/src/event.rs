use std::fmt;

const ARGS_LEN: usize = 192;
const COMM_LEN: usize = 16;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Event {
    pub pid: i32,
    pub ppid: i32,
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
            comm: [0; COMM_LEN],
            args: [0; ARGS_LEN],
        }
    }
}

unsafe impl plain::Plain for Event {}

impl Event {
    pub fn comm_str(&self) -> &str {
        let nul = self.comm.iter().position(|&c| c == 0).unwrap_or(COMM_LEN);
        std::str::from_utf8(&self.comm[..nul]).unwrap_or("")
    }

    pub fn args_str(&self) -> &str {
        let nul = self.args.iter().position(|&c| c == 0).unwrap_or(ARGS_LEN);
        std::str::from_utf8(&self.args[..nul]).unwrap_or("")
    }
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:6} {:6} {:6} {:6} {:16} {}",
            self.pid,
            self.ppid,
            self.uid,
            self.gid,
            self.comm_str(),
            self.args_str()
        )
    }
}
