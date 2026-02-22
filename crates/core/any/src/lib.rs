use core::time::Duration;
use std::vec::Vec;

#[derive(Debug)]
pub enum AnyError {
    #[cfg(feature = "libbpf")]
    Libbpf(execsnoop_libbpf_attempt::Error),
    #[cfg(feature = "aya")]
    Aya(execsnoop_aya_attempt::Error),
    UnknownBackend,
}

impl std::fmt::Display for AnyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            #[cfg(feature = "libbpf")]
            Self::Libbpf(e) => e.fmt(f),
            #[cfg(feature = "aya")]
            Self::Aya(e) => e.fmt(f),
            Self::UnknownBackend => write!(f, "unknown backend"),
        }
    }
}

pub enum AnyBackend {
    #[cfg(feature = "libbpf")]
    Libbpf(execsnoop_libbpf_attempt::LibbpfBackend),
    #[cfg(feature = "aya")]
    Aya(execsnoop_aya_attempt::AyaBackend),
}

impl AnyBackend {
    #[cfg(feature = "libbpf")]
    pub fn libbpf() -> Result<Self, AnyError> {
        execsnoop_libbpf_attempt::LibbpfBackend::new()
            .map(Self::Libbpf)
            .map_err(AnyError::Libbpf)
    }

    #[cfg(feature = "aya")]
    pub fn aya() -> Result<Self, AnyError> {
        execsnoop_aya_attempt::AyaBackend::new()
            .map(Self::Aya)
            .map_err(AnyError::Aya)
    }

    #[cfg(feature = "aya")]
    pub fn aya_with_memlock(limit: u64) -> Result<Self, AnyError> {
        execsnoop_aya_attempt::AyaBackend::new_with_memlock(limit)
            .map(Self::Aya)
            .map_err(AnyError::Aya)
    }

    pub fn from_name(name: &str) -> Result<Self, AnyError> {
        match name {
            #[cfg(feature = "libbpf")]
            "libbpf" => Self::libbpf(),
            #[cfg(feature = "aya")]
            "aya" => Self::aya(),
            _ => Err(AnyError::UnknownBackend),
        }
    }
}

impl execsnoop_backend::Backend for AnyBackend {
    type Error = AnyError;

    fn new() -> Result<Self, Self::Error> {
        #[cfg(feature = "libbpf")]
        return Self::libbpf();

        #[cfg(all(not(feature = "libbpf"), feature = "aya"))]
        return Self::aya();

        #[cfg(all(not(feature = "libbpf"), not(feature = "aya")))]
        return Err(AnyError::UnknownBackend);
    }

    fn attach(&mut self) -> Result<(), Self::Error> {
        match self {
            #[cfg(feature = "libbpf")]
            Self::Libbpf(b) => b.attach().map_err(AnyError::Libbpf),
            #[cfg(feature = "aya")]
            Self::Aya(b) => b.attach().map_err(AnyError::Aya),
        }
    }

    fn poll(&mut self, timeout: Duration) -> Result<Vec<execsnoop_backend::Event>, Self::Error> {
        match self {
            #[cfg(feature = "libbpf")]
            Self::Libbpf(b) => b.poll(timeout).map_err(AnyError::Libbpf),
            #[cfg(feature = "aya")]
            Self::Aya(b) => b.poll(timeout).map_err(AnyError::Aya),
        }
    }
}

#[cfg(feature = "aya")]
pub use execsnoop_aya_attempt::set_memlock_limit;

pub use execsnoop_backend::{Backend, Event, ARGS_LEN, COMM_LEN};
