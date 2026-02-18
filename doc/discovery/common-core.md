# Common Core: Unifying execsnoop Backends

## Initial Goal

Create a unified core crate providing:
1. Shared `Event` type usable by both libbpf-rs and aya backends
2. `Backend` trait defining common interface (`new()`, `attach()`, `poll()`)
3. Single source of truth for Event across eBPF and userspace

## Problems Encountered

### 1. BPF Target vs std/alloc

The `execsnoop-aya-ebpf` crate compiles for `bpfel-unknown-none` target, which:
- Requires `#![no_std]` and `#![no_main]`
- Cannot link against `std` or `alloc` crates
- Provides its own `panic_impl` lang item

### 2. Backend Trait Needs Vec

The `Backend` trait's `poll()` returns `Vec<Event>` which requires `alloc`. This means:
- Backend trait cannot be in a pure `no_std` crate
- Need to split: event (pure no_std) vs backend (no_std + alloc)

### 3. Orphan Rule for Trait Impls

Cannot implement `serde::Serialize` or `plain::Plain` for types defined in another crate. These impls must live in the same crate as `Event`.

## Final Architecture

```
execsnoop-core-event/     # Pure no_std, no alloc
├── Event                 # Shared type with Display
├── serde impl            # Optional, behind feature
└── plain::Plain impl     # Optional, behind feature

execsnoop-core-backend/   # no_std + alloc
├── Backend trait         # Common interface
├── BackendError trait    # Blanket impl for Debug+Display+Send+Sync
└── re-exports Event      # With serde+plain features enabled

execsnoop-aya-common/     # no_std, for eBPF
├── re-exports Event      # From core-event, no features
└── (no Backend)          # Can't use alloc

execsnoop-rs/             # libbpf backend
├── LibbpfBackend         # Implements Backend
└── re-exports from backend

execsnoop-aya/            # aya backend
├── AyaBackend            # Implements Backend
└── re-exports from backend
```

### Key Decisions

1. **Split event/backend**: `execsnoop-core-event` is pure `no_std`, `execsnoop-core-backend` adds `alloc` for `Vec<Event>`
2. **Feature-gated serde/plain**: Impl lives in `execsnoop-core-event` to avoid orphan rule
3. **BackendError blanket impl**: Simpler bound than `std::error::Error`, works in no_std
4. **eBPF uses core-event directly**: `execsnoop-aya-common` re-exports with `default-features = false`

---

## Follow-up Options

### Option 1: Current Architecture (Recommended)

Single Event definition, shared across all targets.

**Confidence: 9/10**

### Option 2: Unified Binary with Feature Flags

Create a single binary that can use either backend:

```toml
[features]
default = ["libbpf"]
libbpf = ["execsnoop-rs"]
aya-backend = ["execsnoop-aya"]
```

**Confidence: 8/10**

---

## Recommendation

1. **Keep current architecture** - Works well, single Event definition
2. **Consider unified binary** - Nice UX improvement for users

---

## After RingBuf Migration

Once aya switches from PerfEventArray to RingBuf:

1. The `poll()` interface becomes more similar between backends
2. RingBuf provides callback-based API like libbpf's RingBuffer
3. May enable a cleaner callback-based abstraction:

```rust
pub trait CallbackBackend {
    type Error: BackendError;
    
    fn new() -> Result<Self, Self::Error>;
    fn attach(&mut self) -> Result<(), Self::Error>;
    fn subscribe<F>(&mut self, callback: F) -> Result<(), Self::Error>
    where
        F: FnMut(Event) + Send + 'static;
}
```

This would align better with tokio/async runtimes and eliminate the polling loop pattern.
