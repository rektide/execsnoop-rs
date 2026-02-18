#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

pub trait BackendError: fmt::Debug + fmt::Display + Send + Sync + 'static {}
impl<T: fmt::Debug + fmt::Display + Send + Sync + 'static> BackendError for T {}

pub trait Backend {
    type Error: BackendError;

    fn new() -> Result<Self, Self::Error>
    where
        Self: Sized;

    fn attach(&mut self) -> Result<(), Self::Error>;

    fn poll(&mut self, timeout: Duration) -> Result<Vec<Event>, Self::Error>;
}

pub use execsnoop_core_event::{Event, ARGS_LEN, COMM_LEN};
