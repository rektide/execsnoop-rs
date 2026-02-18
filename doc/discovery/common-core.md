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

## Can Backend Be no_std?

Let's analyze what the `Backend` trait actually requires:

```rust
pub trait Backend {
    type Error: std::error::Error + Send + Sync + 'static;
    
    fn new() -> Result<Self, Self::Error>;
    fn attach(&mut self) -> Result<(), Self::Error>;
    fn poll(&mut self, timeout: Duration) -> Result<Vec<Event>, Self::Error>;
}
```

### Dependency Analysis

| Item | Available In | Notes |
|------|-------------|-------|
| `Duration` | `core::time::Duration` | ✅ Already in core, no std needed |
| `Vec<Event>` | `alloc::vec::Vec` | Requires `alloc` crate |
| `Error` trait | `core::error::Error` | Nightly only, or use custom bound |
| `Result` | `core::result::Result` | ✅ In core |
| `Send`, `Sync` | `core::marker` | ✅ In core |

### Key Insight

**Backend is never used by eBPF code.** It's purely a userspace trait for loading/attaching/polling BPF programs. The eBPF crate only needs the `Event` type.

This suggests a split architecture:

```
execsnoop-core/           # no_std + alloc
├── Event                 # No alloc needed
├── Backend trait         # Needs alloc for Vec<Event>
└── (no serde/plain)      # Those need std

execsnoop-aya-ebpf/       # no_std, no alloc
└── uses only Event       # From core, feature-gated
```

### Option A: no_std + alloc for Backend

```rust
// execsnoop-core/src/lib.rs
#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use core::time::Duration;

pub struct Event { ... }  // Same as before

pub trait Backend {
    type Error: core::fmt::Debug + Send + Sync + 'static;
    
    fn new() -> Result<Self, Self::Error> where Self: Sized;
    fn attach(&mut self) -> Result<(), Self::Error>;
    fn poll(&mut self, timeout: Duration) -> Result<Vec<Event>, Self::Error>;
}
```

**Can eBPF depend on this?**

The `Event` type needs neither std nor alloc. If we feature-gate properly:

```toml
# execsnoop-core/Cargo.toml
[features]
default = ["std"]
std = ["alloc", "serde", "plain"]
alloc = []

# execsnoop-aya-ebpf/Cargo.toml  
[dependencies]
execsnoop-core = { path = "...", default-features = false }
# No alloc feature, just the base no_std Event
```

**Problem:** Even without enabling features, cargo still needs to compile the crate. If the crate has `extern crate alloc` at the root, the eBPF target will fail because `alloc` isn't available for `bpfel-unknown-none`.

**Confidence: 4/10** - The alloc dependency at crate root blocks this.

### Option B: Separate Crates for Event vs Backend

```
execsnoop-core/           # Pure no_std, no alloc
└── Event only

execsnoop-backend/        # no_std + alloc OR std
├── Depends on execsnoop-core
├── Backend trait
└── Error wrapper types
```

```rust
// execsnoop-core/src/lib.rs
#![no_std]

pub struct Event { ... }

// execsnoop-backend/src/lib.rs
#![no_std]
extern crate alloc;

use alloc::vec::Vec;
use core::time::Duration;
use execsnoop_core::Event;

pub trait Backend { ... }
```

**What's left in Backend crate?**
- `Backend` trait definition
- Possibly a generic `Error` wrapper type
- Helper types for callback-based APIs

**Can eBPF use this?**
- eBPF depends only on `execsnoop-core` (pure no_std)
- Userspace backends depend on `execsnoop-backend`
- Clean separation

**Confidence: 8/10** - This architecture works. The only cost is an extra crate.

### Option C: Core with Conditional Backend

```rust
// execsnoop-core/src/lib.rs
#![no_std]

pub struct Event { ... }

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "alloc")]
pub mod backend {
    use alloc::vec::Vec;
    use core::time::Duration;
    use crate::Event;
    
    pub trait Backend { ... }
}
```

The `alloc` dependency is only compiled when the feature is enabled. eBPF would use `default-features = false` and never see the alloc code.

**Confidence: 7/10** - Should work, but conditional module exports can be tricky.

### Option D: Invert - eBPF Owns Event

Instead of trying to share from core to eBPF, have eBPF define Event:

```
execsnoop-aya-common/     # no_std, used by eBPF
└── Event definition

execsnoop-aya-ebpf/       # uses common::Event
execsnoop-rs/             # copies Event layout from C header

execsnoop-core/           # std only, for Backend
├── Defines its own Event (must match layout)
└── Backend trait
```

This is essentially what we have now, just acknowledging the duplication is intentional.

**Confidence: 9/10** - Current approach, works fine.

---

## What Would Be in execsnoop-backend?

If we split to `execsnoop-core` (Event only) + `execsnoop-backend` (trait):

```
execsnoop-backend/
├── Cargo.toml
│   [dependencies]
│   execsnoop-core = { path = "../core" }
│   
└── src/lib.rs
    #![no_std]
    extern crate alloc;
    
    use alloc::vec::Vec;
    use core::time::Duration;
    use execsnoop_core::Event;
    
    /// Simple error bound that works without std::error::Error
    pub trait BackendError: core::fmt::Debug + core::fmt::Display + Send + Sync + 'static {}
    impl<T: core::fmt::Debug + core::fmt::Display + Send + Sync + 'static> BackendError for T {}
    
    pub trait Backend {
        type Error: BackendError;
        
        fn new() -> Result<Self, Self::Error> where Self: Sized;
        fn attach(&mut self) -> Result<(), Self::Error>;
        fn poll(&mut self, timeout: Duration) -> Result<Vec<Event>, Self::Error>;
    }
    
    // Optional: callback-based variant for RingBuf
    pub trait CallbackBackend {
        type Error: BackendError;
        
        fn new() -> Result<Self, Self::Error>;
        fn attach(&mut self) -> Result<(), Self::Error>;
        fn subscribe<F>(&mut self, callback: F) -> Result<(), Self::Error>
        where
            F: FnMut(Event) + Send + 'static;
    }
```

That's it - ~40 lines. Very minimal crate.

**Worth it?** Only if we want eBPF to share the Event type with core. Given the current duplication is ~20 lines and never changes, probably not worth the extra crate.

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
