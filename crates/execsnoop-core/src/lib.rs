#![cfg_attr(not(feature = "std"), no_std)]

use core::fmt;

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

impl Event {
    pub fn comm_str(&self) -> &str {
        let nul = self.comm.iter().position(|&c| c == 0).unwrap_or(COMM_LEN);
        core::str::from_utf8(&self.comm[..nul]).unwrap_or("")
    }

    pub fn args_str(&self) -> &str {
        let nul = self.args.iter().position(|&c| c == 0).unwrap_or(ARGS_LEN);
        core::str::from_utf8(&self.args[..nul]).unwrap_or("")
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

#[cfg(feature = "std")]
pub trait Backend {
    type Error: std::error::Error + Send + Sync + 'static;

    fn new() -> Result<Self, Self::Error>
    where
        Self: Sized;

    fn attach(&mut self) -> Result<(), Self::Error>;

    fn poll(&mut self, timeout: std::time::Duration) -> Result<std::vec::Vec<Event>, Self::Error>;
}

#[cfg(feature = "std")]
impl serde::Serialize for Event {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct;
        let mut s = serializer.serialize_struct("Event", 6)?;
        s.serialize_field("pid", &self.pid)?;
        s.serialize_field("ppid", &self.ppid)?;
        s.serialize_field("uid", &self.uid)?;
        s.serialize_field("gid", &self.gid)?;
        s.serialize_field("comm", &self.comm_str())?;
        s.serialize_field("args", &self.args_str())?;
        s.end()
    }
}

#[cfg(feature = "std")]
unsafe impl plain::Plain for Event {}
