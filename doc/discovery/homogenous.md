# Homogeneous BPF Abstractions: libbpf-rs vs aya

## Executive Summary

Both libbpf-rs and aya provide Rust interfaces to eBPF, but with fundamentally different approaches:

| Aspect | libbpf-rs | aya |
|--------|-----------|-----|
| **Origin** | Bindings to C libbpf | Pure Rust from scratch |
| **BPF Language** | C (with vmlinux.h) | Rust (aya-ebpf) |
| **Build Dependencies** | clang, libelf, libbpf | bpf-linker, LLVM |
| **CO-RE Support** | Via libbpf BTF | Via aya-obj BTF |
| **Async Support** | Manual polling | Native async/await |
| **Map Access** | Skeleton-typed | Runtime try_into |
| **Event Buffer** | RingBuffer (shared) | PerfEventArray (per-CPU) |

---

## Detailed Comparison

### 1. Build System

#### libbpf-rs

```rust
// build.rs
use libbpf_cargo::SkeletonBuilder;

fn main() {
    SkeletonBuilder::new()
        .source("src/bpf/program.bpf.c")
        .clang_args(["-I", vmlinux::include_path_root().join(arch)])
        .build_and_generate(&out)
        .unwrap();
}
```

**Requirements:**
- `clang` for compiling C BPF code
- `libelf-dev`, `libbpf-dev` for linking
- `vmlinux.h` from libbpf or kernel
- Build time: ~2-5 seconds

#### aya

```rust
// build.rs
fn main() -> aya_build::Result<()> {
    aya_build::build_ebpf(
        [aya_build::Package {
            name: "myprogram-ebpf",
            root_dir: "../myprogram-ebpf",
            no_default_features: false,
            features: &[],
        }],
        aya_build::Toolchain::Nightly,
    )
}
```

**Requirements:**
- `bpf-linker` (Rust BPF linker, depends on LLVM)
- Nightly Rust with `rust-src` component
- Build time: ~10-30 seconds (compiles Rust core)

**Trade-offs:**

| | libbpf-rs | aya |
|--|-----------|-----|
| Build speed | Faster | Slower |
| Dependencies | System packages | Rust toolchain |
| Cross-compilation | Standard cross compilers | bpf-linker complexity |
| Debug symbols | Standard DWARF | Limited BPF debug |
| IDE support | C tooling | Rust tooling |

---

### 2. Loading BPF Programs

#### libbpf-rs

```rust
// Skeleton pattern - types generated at build time
let skel_builder = MySkelBuilder::default();
let open_object = Box::leak(Box::new(MaybeUninit::<OpenObject>::uninit()));
let open_skel = skel_builder.open(open_object)?;
// Configure rodata if needed
let mut skel = open_skel.load()?;
skel.attach()?;
```

**Characteristics:**
- **Skeleton**: Generated Rust types for maps, programs, rodata
- **OpenObject**: Must be leaked for 'static lifetime
- **Typed access**: `skel.maps.my_map`, `skel.progs.my_prog`
- **Two-phase loading**: open → configure → load

#### aya

```rust
// Runtime loading - types via try_into
let mut ebpf = Ebpf::load(include_bytes_aligned!(concat!(
    env!("OUT_DIR"), "/myprogram-ebpf"
)))?;

let prog: &mut TracePoint = ebpf
    .program_mut("my_tracepoint")?
    .try_into()?;
prog.load()?;
prog.attach("sched", "sched_switch")?;
```

**Characteristics:**
- **Dynamic typing**: Maps/programs accessed by string name
- **try_into()**: Runtime type conversion
- **Single-phase loading**: load() returns ready object
- **No skeleton**: No generated code, more runtime checks

---

### 3. Map Access Patterns

#### libbpf-rs

```rust
// Typed access via skeleton
let value = skel.maps.my_hash.lookup(&key, 0)?;
skel.maps.my_hash.insert(&key, &value, 0)?;

// RingBuffer with callback
let ring = RingBufferBuilder::new()
    .add(&skel.maps.events, |data| {
        process(data);
        0
    })?
    .build()?;
```

**Characteristics:**
- Map handles are typed via skeleton
- Key/value types known at compile time
- RingBuffer: single shared buffer (kernel 5.8+)

#### aya

```rust
// Dynamic access with type conversion
let mut map: HashMap<_, MyKey, MyValue> = ebpf
    .map_mut("my_hash")?
    .try_into()?;
let value = map.get(&key, 0)?;

// PerfEventArray with polling
let mut perf: PerfEventArray<_> = ebpf.map_mut("EVENTS")?.try_into()?;
let buf = perf.open(cpu_id, None)?;
let events = buf.read_events(&mut buffers)?;
```

**Characteristics:**
- Map type determined at runtime via `try_into()`
- Can fail at runtime if type mismatch
- PerfEventArray: per-CPU buffers (older API)

---

### 4. Event Reading

#### libbpf-rs (RingBuffer)

```rust
let ring = RingBufferBuilder::new()
    .add(&skel.maps.events, |data: &[u8]| {
        let mut event = Event::default();
        plain::copy_from_bytes(&mut event, data).ok();
        handle(event);
        0
    })?
    .build()?;

loop {
    ring.poll(Duration::from_millis(100))?;
}
```

**Pros:**
- Single shared buffer (memory efficient)
- Callback-based (event-driven)
- Returns i32 for control flow

**Cons:**
- Requires kernel 5.8+
- Callback can't be async

#### aya (PerfEventArray)

```rust
let mut perf: PerfEventArray<_> = ebpf.map_mut("EVENTS")?.try_into()?;
let mut buffers: Vec<PerfEventArrayBuffer<_>> = Vec::new();

for cpu in online_cpus()? {
    buffers.push(perf.open(cpu, None)?);
}

loop {
    for buf in &mut buffers {
        let mut out = [BytesMut::with_capacity(1024); 8];
        let events = buf.read_events(&mut out)?;
        for data in out.iter().take(events.read) {
            handle_event(data);
        }
    }
    std::thread::sleep(Duration::from_millis(100));
}
```

**Pros:**
- Works on older kernels (4.4+)
- More control over polling
- Can integrate with async/epoll

**Cons:**
- Per-CPU buffers (more memory)
- Manual buffer management
- Must poll each CPU separately

---

### 5. BPF Program Language

#### libbpf-rs (C)

```c
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

struct event {
    u32 pid;
    char comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

SEC("tp/sched/sched_process_exec")
int handle_exec(void *ctx) {
    struct event *e;
    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;
    e->pid = bpf_get_current_pid_tgid() >> 32;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
```

#### aya (Rust)

```rust
#![no_std]
#![no_main]

use aya_ebpf::{
    macros::{map, tracepoint},
    maps::RingBuf,
    programs::TracePointContext,
};

#[map]
static mut EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024);

#[tracepoint]
fn handle_exec(ctx: TracePointContext) -> u32 {
    let event = unsafe { EVENTS.reserve::<Event>(0) };
    if let Some(mut e) = event {
        e.pid = bpf_get_current_pid_tgid() >> 32;
        e.submit();
    }
    0
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { loop {} }
```

**Key Differences:**

| Aspect | C (libbpf-rs) | Rust (aya) |
|--------|---------------|------------|
| Memory safety | Manual | Enforced (mostly) |
| Standard library | No | No (#![no_std]) |
| Error handling | Return codes | Result types |
| Tooling | clang, gcc | cargo, rustc |
| Learning curve | Familiar to C devs | Rust BPF subset |
| Kernel headers | vmlinux.h (CO-RE) | aya-ebpf-bindings |
| Debugging | pahole, bpftool | Limited |
| Code size | Often smaller | Often larger |

---

## Homogenization Strategies

### Strategy 1: Event Abstraction Layer

Create a shared event type and processing interface:

```rust
// execsnoop-core/src/lib.rs
pub trait ExecEvent: Sized {
    fn pid(&self) -> u32;
    fn ppid(&self) -> u32;
    fn uid(&self) -> u32;
    fn gid(&self) -> u32;
    fn comm(&self) -> &str;
    fn args(&self) -> &str;
}

pub trait BpfBackend: Sized {
    type Event: ExecEvent;
    type Error: std::error::Error;
    
    fn load() -> Result<Self, Self::Error>;
    fn attach(&mut self) -> Result<(), Self::Error>;
    fn poll(&mut self, timeout: Duration) -> Result<Vec<Self::Event>, Self::Error>;
}
```

**Implementation for libbpf-rs:**

```rust
pub struct LibbpfBackend {
    skel: execsnoop_rs::ExecsnoopSkel<'static>,
    ring: libbpf_rs::RingBuffer<'static>,
}

impl BpfBackend for LibbpfBackend {
    type Event = execsnoop_rs::Event;
    type Error = anyhow::Error;
    
    fn load() -> Result<Self, Self::Error> {
        let skel_builder = execsnoop_rs::ExecsnoopSkelBuilder::default();
        let open_object = Box::leak(Box::new(MaybeUninit::uninit()));
        let open_skel = skel_builder.open(open_object)?;
        let mut skel = open_skel.load()?;
        skel.attach()?;
        
        let ring = create_ring_buffer(&skel, |data| {
            // Buffer events internally
            0
        })?;
        
        Ok(Self { skel, ring })
    }
    
    fn poll(&mut self, timeout: Duration) -> Result<Vec<Self::Event>, Self::Error> {
        self.ring.poll(timeout)?;
        // Return accumulated events
        Ok(self.events.drain().collect())
    }
}
```

**Implementation for aya:**

```rust
pub struct AyaBackend {
    ebpf: aya::Ebpf,
    buffers: Vec<PerfEventArrayBuffer<MapData>>,
}

impl BpfBackend for AyaBackend {
    type Event = execsnoop_aya_common::Event;
    type Error = anyhow::Error;
    
    fn load() -> Result<Self, Self::Error> {
        let mut ebpf = Ebpf::load(include_bytes_aligned!(...))?;
        // Attach programs...
        let mut perf_array: PerfEventArray<_> = ebpf.map_mut("EVENTS")?.try_into()?;
        let buffers = online_cpus()?
            .map(|cpu| perf_array.open(cpu, None))
            .collect::<Result<Vec<_>, _>>()?;
        
        Ok(Self { ebpf, buffers })
    }
    
    fn poll(&mut self, _timeout: Duration) -> Result<Vec<Self::Event>, Self::Error> {
        let mut events = Vec::new();
        for buf in &mut self.buffers {
            let mut out_bufs = [BytesMut::with_capacity(1024); 8];
            let result = buf.read_events(&mut out_bufs)?;
            for data in out_bufs.iter().take(result.read) {
                if data.len() >= std::mem::size_of::<Event>() {
                    let event: &Event = unsafe { &*(data.as_ptr() as *const Event) };
                    events.push(event.clone());
                }
            }
        }
        Ok(events)
    }
}
```

---

### Strategy 2: Builder Pattern with Feature Flags

```rust
// Cargo.toml
[features]
default = ["libbpf"]
libbpf = ["dep:libbpf-rs", "dep:libbpf-cargo"]
aya-backend = ["dep:aya", "dep:aya-build"]

// src/lib.rs
#[cfg(feature = "libbpf")]
pub use libbpf_impl::LibbpfBackend as Backend;

#[cfg(feature = "aya-backend")]
pub use aya_impl::AyaBackend as Backend;

pub trait Backend {
    // Common interface
}
```

---

### Strategy 3: Procedural Macro Unification

Create a macro that generates both C and Rust BPF code:

```rust
#[bpf_program]
mod execsnoop {
    #[map(name = "EVENTS", type = "ringbuf", size = 256 * 1024)]
    static EVENTS: RingBuf<Event>;
    
    #[tracepoint(category = "sched", name = "sched_process_exec")]
    fn handle_exec(ctx: TracePointContext) -> i32 {
        let event = EVENTS.reserve()?;
        event.pid = bpf_get_current_pid_tgid() >> 32;
        event.submit();
        0
    }
}
```

The macro would:
1. Generate C code for libbpf-rs builds
2. Generate Rust aya-ebpf code for aya builds
3. Generate common userspace types

**Pros:**
- Write once, compile for either backend
- Type safety across both implementations

**Cons:**
- Complex macro implementation
- Limited to intersection of features
- Debugging harder

---

### Strategy 4: Trait-Based Map Abstraction

```rust
pub trait BpfMap<K, V> {
    fn lookup(&self, key: &K) -> Result<Option<V>>;
    fn update(&self, key: &K, value: &V, flags: u64) -> Result<()>;
    fn delete(&self, key: &K) -> Result<()>;
}

// libbpf-rs implementation
pub struct LibbpfMap<M> {
    inner: M,
    _marker: PhantomData<(K, V)>,
}

impl<K: Pod, V: Pod, M: libbpf_rs::Map> BpfMap<K, V> for LibbpfMap<M> {
    fn lookup(&self, key: &K) -> Result<Option<V>> {
        self.inner.lookup(key, 0)?.map(|v| {
            let mut val = V::default();
            plain::copy_from_bytes(&mut val, &v)?;
            Ok(val)
        }).transpose()
    }
    // ...
}

// aya implementation  
pub struct AyaMap<K, V> {
    inner: aya::maps::HashMap<MapData, K, V>,
}

impl<K: Pod, V: Pod> BpfMap<K, V> for AyaMap<K, V> {
    fn lookup(&self, key: &K) -> Result<Option<V>> {
        self.inner.get(key, 0).map(Some).or(Ok(None))
    }
    // ...
}
```

---

### Strategy 5: Configuration-Driven Backend Selection

```rust
// config.toml
[backend]
type = "libbpf"  # or "aya"

[program]
name = "execsnoop"
tracepoint = { category = "sched", name = "sched_process_exec" }

[maps.events]
type = "ringbuf"  # libbpf: RingBuffer, aya: PerfEventArray
size = 262144

[event]
fields = [
    { name = "pid", type = "u32" },
    { name = "ppid", type = "u32" },
    { name = "comm", type = "[u8; 16]" },
]
```

A build script reads config and generates appropriate code.

---

## Detailed API Comparison

### Program Loading

| Step | libbpf-rs | aya |
|------|-----------|-----|
| 1. Create builder | `SkelBuilder::default()` | `EbpfLoader::new()` |
| 2. Open | `builder.open(&mut obj)?` | N/A |
| 3. Configure | `open_skel.maps.rodata_data.x = y` | `loader.override_global("x", &y)` |
| 4. Load | `open_skel.load()?` | `loader.load(bytes)?` |
| 5. Get program | `skel.prog_mut("name")?` | `ebpf.program_mut("name")?` |
| 6. Type convert | Already typed | `.try_into()` |
| 7. Load program | `.load()?` | `.load()?` |
| 8. Attach | `.attach()` | `.attach(category, name)` |

### Map Operations

| Operation | libbpf-rs | aya |
|-----------|-----------|-----|
| Get map | `skel.maps.my_map` | `ebpf.map("my_map")?.try_into()?` |
| Lookup | `map.lookup(&key, 0)?` | `map.get(&key, 0)?` |
| Update | `map.update(&k, &v, 0)?` | `map.insert(k, v, 0)?` |
| Delete | `map.delete(&k)?` | `map.remove(&k)?` |
| Iterate | `map.keys()` / `map.values()` | `map.iter()` |

### Event Buffer

| Aspect | libbpf-rs RingBuffer | aya PerfEventArray |
|--------|---------------------|-------------------|
| Buffer type | Shared ring | Per-CPU perf buffer |
| Min kernel | 5.8 | 4.4 |
| Data structure | `RingBuffer` | `PerfEventArray` + `PerfEventArrayBuffer` |
| API | `RingBufferBuilder::add(cb)` | `perf.open(cpu)` + `read_events()` |
| Polling | `ring.poll(timeout)` | Manual loop over CPUs |
| Callback | Yes (closure) | No (returns Vec) |
| Lost events | Automatic | Via `Events.lost` |

---

## Recommended Homogenization Path

### Phase 1: Common Event Types

```rust
// execsnoop-common/src/event.rs
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ExecEvent {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub comm: [u8; 16],
    pub args: [u8; 192],
}

impl ExecEvent {
    pub fn comm_str(&self) -> &str { /* ... */ }
    pub fn args_str(&self) -> &str { /* ... */ }
}

// Used by both backends
```

### Phase 2: Backend Trait

```rust
pub trait ExecsnoopBackend {
    fn new() -> Result<Self> where Self: Sized;
    fn attach(&mut self) -> Result<()>;
    fn poll(&mut self, timeout: Duration) -> Result<Vec<ExecEvent>>;
}
```

### Phase 3: Unified Binary

```rust
// Single binary that works with either backend
fn main() -> Result<()> {
    #[cfg(feature = "libbpf")]
    let mut backend = execsnoop_libbpf::Backend::new()?;
    
    #[cfg(feature = "aya")]
    let mut backend = execsnoop_aya::Backend::new()?;
    
    backend.attach()?;
    
    loop {
        for event in backend.poll(Duration::from_millis(100))? {
            println!("{}", serde_json::to_string(&event)?);
        }
    }
}
```

### Phase 4: Feature Flag Switching

```toml
# Consumer's Cargo.toml
[dependencies]
execsnoop = { version = "0.1", features = ["libbpf"] }
# or
execsnoop = { version = "0.1", features = ["aya"] }
```

---

## Full Homogenized Architecture

```
execsnoop/
├── execsnoop-core/           # Shared types and traits
│   ├── src/
│   │   ├── event.rs          # ExecEvent struct
│   │   ├── backend.rs        # Backend trait
│   │   └── lib.rs
│   └── Cargo.toml
│
├── execsnoop-libbpf/         # libbpf-rs implementation
│   ├── src/
│   │   ├── bpf/
│   │   │   └── execsnoop.bpf.c
│   │   ├── backend.rs        # Implements Backend
│   │   └── lib.rs
│   ├── build.rs
│   └── Cargo.toml
│
├── execsnoop-aya/            # aya implementation  
│   ├── src/
│   │   ├── bpf/
│   │   │   └── main.rs       # aya-ebpf program
│   │   ├── backend.rs        # Implements Backend
│   │   └── lib.rs
│   ├── build.rs
│   └── Cargo.toml
│
└── execsnoop-bin/            # Unified binary
    ├── src/main.rs
    └── Cargo.toml
        [features]
        default = ["libbpf"]
        libbpf = ["execsnoop-libbpf"]
        aya = ["execsnoop-aya"]
```

---

## Trade-off Matrix

| Feature | libbpf-rs | aya | Homogenized |
|---------|-----------|-----|-------------|
| C toolchain required | Yes | No | Either |
| Pure Rust | No | Yes | Both options |
| Build speed | Fast | Slow | Either |
| RingBuffer | Yes | PerfArray only | Abstracted |
| Skeleton types | Generated | Runtime | Trait-based |
| Async support | Manual | Better | Unified trait |
| Kernel version | 5.8+ for RingBuf | 4.4+ for PerfArray | Graceful degradation |
| Learning curve | C + Rust | Rust only | Single API |
| Ecosystem maturity | Mature | Growing | Best of both |

---

## Conclusion

The key differences between libbpf-rs and aya stem from their origins:

1. **libbpf-rs** wraps C libbpf, inheriting its patterns (skeletons, CO-RE via BTF from C)
2. **aya** is pure Rust, requiring bpf-linker but no C toolchain

To homogenize:

1. **Define common traits** for backends, maps, events
2. **Share event types** via a common crate
3. **Feature flags** to select backend at compile time
4. **Abstract event reading** behind a polling interface
5. **Unify error handling** with common error types

This allows consumers to:
- Write code once
- Switch backends via Cargo features
- Choose based on deployment constraints (C toolchain, kernel version)
- Maintain both implementations with shared tests
