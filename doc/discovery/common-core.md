# Common Core: Unifying execsnoop Backends

## Initial Goal

Create a unified `execsnoop-core` crate providing:
1. Shared `Event` type usable by both libbpf-rs and aya backends
2. `Backend` trait defining common interface (`new()`, `attach()`, `poll()`)
3. Feature-flag based backend selection for consumers

## Problems Encountered

### 1. BPF Target vs std/alloc

The `execsnoop-aya-ebpf` crate compiles for `bpfel-unknown-none` target, which:
- Requires `#![no_std]` and `#![no_main]`
- Cannot link against `std` or `alloc` crates
- Provides its own `panic_impl` lang item

When `execsnoop-aya-ebpf` depended on `execsnoop-core` (even with `default-features = false`), cargo still tried to compile it for the host target alongside the BPF target, causing:

```
error[E0152]: found duplicate lang item `panic_impl`
  = note: the lang item is first defined in crate `std` (which `execsnoop_core` depends on)
```

### 2. Backend Trait Requires std

The `Backend` trait needs:
- `std::time::Duration` for `poll()`
- `std::vec::Vec<Event>` for return type
- `std::error::Error` for error bounds

These require `std`, making the trait unusable from eBPF code anyway.

### 3. Type Layout Must Match Exactly

Both C (libbpf) and Rust (aya-ebpf) BPF programs emit events. The Event struct layout must be `#[repr(C)]` and identical across:
- C header (`execsnoop.bpf.h`)
- `execsnoop-core::Event` (userspace)
- `execsnoop-aya-common::Event` (eBPF)

## What We Ended Up With

```
execsnoop-core/          # Userspace only
├── Event                # Shared type with Display, Serialize
├── Backend trait        # Common interface
└── plain::Plain impl    # For libbpf-rs

execsnoop-aya-common/    # no_std, for eBPF
├── Event                # DUPLICATE of core::Event
└── (no Backend)         # Can't use std

execsnoop-rs/            # libbpf backend
├── LibbpfBackend        # Implements Backend
└── pub use Event        # Re-exports from core

execsnoop-aya/           # aya backend
├── AyaBackend           # Implements Backend
└── converts Event       # aya-common::Event → core::Event
```

### The Duplication Problem

`Event` is defined twice with identical layout:
- `execsnoop-core/src/lib.rs` (userspace)
- `execsnoop-aya-common/src/lib.rs` (eBPF)

The aya backend must convert between them:
```rust
// In execsnoop-aya/src/lib.rs
fn poll(&mut self, ...) -> Result<Vec<execsnoop_core::Event>, ...> {
    // ...
    let event: &execsnoop_aya_common::Event = unsafe { &*(...) };
    // Must copy field-by-field to core::Event
    events.push(execsnoop_core::Event { ... });
}
```

This works but is error-prone if the types diverge.

---

## Follow-up Options

### Option 1: Accept the Duplication (Recommended)

Keep the current structure. The duplication is minimal (one struct definition) and explicit.

**Confidence: 9/10**

Pros:
- Works now, no risk
- Clear separation of concerns
- eBPF code is isolated

Cons:
- Must keep two Event definitions in sync
- Manual conversion in aya backend

### Option 2: Make execsnoop-core Fully no_std

Remove all std dependencies from `execsnoop-core`:
- `Event` stays (no std needed)
- Move `Backend` trait to separate crate (`execsnoop-backend`)
- `execsnoop-aya-common` re-exports `Event` from core

```
execsnoop-core/           # no_std, only Event
execsnoop-backend/        # std, Backend trait
execsnoop-aya-common/     # re-exports core::Event
```

**Confidence: 7/10**

Pros:
- Single Event definition
- eBPF can use it directly

Cons:
- More crates
- Backend trait still needs std anyway
- Build complexity (need to ensure core doesn't pull in alloc)

### Option 3: Code Generation via Build Script

A build script reads a schema file and generates:
1. C header for libbpf
2. Rust Event for userspace
3. Rust Event for eBPF

```toml
# event.toml
[event]
fields = [
    { name = "pid", type = "u32" },
    { name = "ppid", type = "u32" },
    ...
]
```

**Confidence: 5/10**

Pros:
- Single source of truth
- Can add validation

Cons:
- Complex build setup
- IDE support suffers
- Debugging generated code is painful

### Option 4: Proc Macro for Event Definition

```rust
#[execsnoop_event]
pub struct Event {
    pub pid: u32,
    pub ppid: u32,
    ...
}
```

Macro generates:
- `#[repr(C)]` attribute
- Default impl
- `Display` impl
- `Serialize` impl
- `plain::Plain` impl

**Confidence: 4/10**

Pros:
- Clean syntax
- Single definition

Cons:
- Macro complexity
- Still need separate definitions for eBPF vs userspace (can't use proc macros in no_std easily)
- Doesn't solve the C header generation

### Option 5: Transmute/Ptr Read with Static Assert

Keep two Event types but add compile-time size/layout verification:

```rust
// In execsnoop-aya/src/lib.rs
const _: () = assert!(
    std::mem::size_of::<execsnoop_aya_common::Event>() 
        == std::mem::size_of::<execsnoop_core::Event>()
);

// Then unsafe transmute instead of field-by-field copy
let event: execsnoop_core::Event = unsafe { 
    std::mem::transmute_copy(&raw_event) 
};
```

**Confidence: 6/10**

Pros:
- Catches layout mismatches at compile time
- Faster conversion (no field copying)

Cons:
- Still have two definitions
- Unsafe transmute is sketchy
- Doesn't check field order, just size

### Option 6: Unified Binary with Feature Flags

Regardless of the duplication issue, create a single binary that can use either backend:

```toml
# execsnoop-bin/Cargo.toml
[features]
default = ["libbpf"]
libbpf = ["execsnoop-rs"]
aya-backend = ["execsnoop-aya"]

[dependencies]
execsnoop-rs = { path = "...", optional = true }
execsnoop-aya = { path = "...", optional = true }
```

```rust
// src/main.rs
#[cfg(feature = "libbpf")]
use execsnoop_rs::LibbpfBackend as Backend;

#[cfg(feature = "aya-backend")]
use execsnoop_aya::AyaBackend as Backend;

fn main() {
    let mut backend = Backend::new()?;
    backend.attach()?;
    loop {
        for event in backend.poll(Duration::from_millis(100))? {
            println!("{}", serde_json::to_string(&event)?);
        }
    }
}
```

**Confidence: 8/10**

Pros:
- Single binary, user-selectable backend
- Tests can run against both backends
- Clean abstraction

Cons:
- Still have Event duplication internally
- Binary size slightly larger if both features enabled

---

## Recommendation

1. **Do Option 6 (Unified Binary)** - High value, low risk
2. **Do Option 5 (Static Assert)** - Quick safety improvement
3. **Keep Option 1 (Accept Duplication)** - The duplication is manageable

Skip Options 2, 3, 4 - they add complexity without sufficient benefit for this project size.

---

## After RingBuf Migration

Once aya switches from PerfEventArray to RingBuf:

1. The `poll()` interface becomes more similar between backends
2. RingBuf provides callback-based API like libbpf's RingBuffer
3. May enable a cleaner abstraction:

```rust
pub trait Backend {
    type Error: std::error::Error + Send + Sync + 'static;
    
    fn new() -> Result<Self, Self::Error>;
    fn attach(&mut self) -> Result<(), Self::Error>;
    
    // Callback-based instead of polling
    fn subscribe<F>(&mut self, callback: F) -> Result<(), Self::Error>
    where
        F: FnMut(Event) + Send + 'static;
    
    // Or async variant
    fn events(&mut self) -> impl Stream<Item = Result<Event, Self::Error>>;
}
```

This would align better with tokio/async runtimes and eliminate the polling loop pattern.
