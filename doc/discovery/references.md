# execsnoop-rc References

A Rust port of perf-tools' execsnoop to libbpf-rs. This document collects reference materials for building this tool.

## Reference Repositories

### Core Dependencies

| Project | Description | Local Path | GitHub |
|---------|-------------|------------|--------|
| [libbpf-rs](https://github.com/libbpf/libbpf-rs) | Idiomatic Rust wrapper around libbpf | `/home/rektide/archive/libbpf/libbpf-rs` | [github.com/libbpf/libbpf-rs](https://github.com/libbpf/libbpf-rs) |
| [libbpf](https://github.com/libbpf/libbpf) | C library for BPF | - | [github.com/libbpf/libbpf](https://github.com/libbpf/libbpf) |

### Original Implementation

| Project | Description | Local Path | GitHub |
|---------|-------------|------------|--------|
| [perf-tools](https://github.com/brendangregg/perf-tools) | Brendan Gregg's original perf-tools with execsnoop | `/home/rektide/archive/brendangregg/perf-tools` | [github.com/brendangregg/perf-tools](https://github.com/brendangregg/perf-tools) |

### Related Implementations

| Project | Description | Local Path | GitHub |
|---------|-------------|------------|--------|
| [system76-scheduler/execsnoop](https://github.com/pop-os/system76-scheduler) | Rust wrapper around execsnoop-bpfcc | `/home/rektide/archive/pop-os/system76-scheduler/execsnoop` | [github.com/pop-os/system76-scheduler](https://github.com/pop-os/system76-scheduler) |
| [bcc tools](https://github.com/iovisor/bcc) | BPF Compiler Collection with execsnoop | - | [github.com/iovisor/bcc](https://github.com/iovisor/bcc) |

---

# Tech Stack Overview

## BPF (Berkeley Packet Filter)

eBPF (extended BPF) is a kernel technology that allows sandboxed programs to run in kernel space without modifying kernel source or loading modules. Key aspects:

- **Tracepoints**: Kernel hooks at specific points (e.g., `sched:sched_process_fork`)
- **Kprobes**: Dynamic kernel function tracing
- **Maps**: Data structures for kernel-userspace communication (hash maps, perf buffers, ring buffers)
- **CO-RE (Compile Once, Run Everywhere)**: BTF-powered portability across kernel versions

## libbpf-rs Architecture

The Rust binding follows this workflow:

```
ObjectBuilder -> OpenObject -> Object
                  |               |
         <pre-load ops>    <post-load interactions>
```

Key components:
- `libbpf-rs`: Runtime library for loading/interacting with BPF objects
- `libbpf-cargo`: Build-time skeleton generation from `.bpf.c` files
- `SkeletonBuilder`: Generates Rust code from BPF C programs

## execsnoop Functionality

The original execsnoop traces `exec()` syscalls to show new process creation:
- PID and PPID of spawned processes
- Command line arguments
- Timestamps
- Filter by process name

---

# File Structure Reference

## libbpf-rs Example Pattern (runqslower)

```
runqslower/
├── Cargo.toml          # Dependencies: libbpf-rs, libbpf-cargo (build)
├── build.rs            # SkeletonBuilder invocation
└── src/
    ├── main.rs         # Userspace code, includes generated skeleton
    └── bpf/
        ├── runqslower.bpf.c    # BPF C program
        ├── runqslower.h        # Shared structures
        └── runqslower.skel.rs  # Generated skeleton (build output)
```

### Key Files

- [`libbpf-rs/src/lib.rs`](/home/rektide/archive/libbpf/libbpf-rs/libbpf-rs/src/lib.rs) - Main library API
- [`libbpf-cargo/src/lib.rs`](/home/rektide/archive/libbpf/libbpf-rs/libbpf-cargo/src/lib.rs) - Build-time skeleton generation
- [`examples/runqslower/`](/home/rektide/archive/libbpf/libbpf-rs/examples/runqslower/) - Canonical example project
- [`perf-tools/execsnoop`](/home/rektide/archive/brendangregg/perf-tools/execsnoop) - Original bash/ftrace implementation

---

# API Surfaces

## libbpf-rs Core Types

From [`libbpf-rs/src/lib.rs`](https://github.com/libbpf/libbpf-rs/blob/master/libbpf-rs/src/lib.rs):

```rust
// Entry point
ObjectBuilder -> OpenObject -> Object

// Skeleton pattern (recommended)
SkelBuilder::default().open(&mut open_object)?
// configure rodata...
.load()?
.attach()?

// Event handling
PerfBufferBuilder::new(&skel.maps.events)
    .sample_cb(handle_event)
    .lost_cb(handle_lost_events)
    .build()?
```

## Key Modules

| Module | Purpose |
|--------|---------|
| `object` | BPF object loading and management |
| `map` | BPF map operations |
| `program` | BPF program attachment |
| `perf_buffer` | Per-CPU event buffer for userspace |
| `ringbuf` | Shared ring buffer (newer alternative) |
| `skeleton` | Generated code integration |

---

# Examples of Use

## From runqslower ([`main.rs`](https://github.com/libbpf/libbpf-rs/blob/master/examples/runqslower/src/main.rs))

```rust
use libbpf_rs::skel::SkelBuilder;
use libbpf_rs::PerfBufferBuilder;

mod runqslower {
    include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/bpf/runqslower.skel.rs"));
}

fn main() -> Result<()> {
    let mut skel_builder = RunqslowerSkelBuilder::default();
    let mut open_object = MaybeUninit::uninit();
    let mut open_skel = skel_builder.open(&mut open_object)?;
    
    // Configure BPF program
    open_skel.maps.rodata_data.min_us = opts.latency;
    
    // Load and attach
    let mut skel = open_skel.load()?;
    skel.attach()?;
    
    // Handle events
    let perf = PerfBufferBuilder::new(&skel.maps.events)
        .sample_cb(handle_event)
        .build()?;
    
    loop { perf.poll(Duration::from_millis(100))?; }
}
```

## Original execsnoop (Bash/ftrace)

From [`perf-tools/execsnoop`](https://github.com/brendangregg/perf-tools/blob/master/execsnoop):

- Uses kprobe on `sys_execve`, `stub_execve`, or `do_execve`
- Reads arguments from `%si` register
- Uses `sched:sched_process_fork` tracepoint for PPID
- Outputs: `PID PPID ARGS`

---

# Options and Alternatives

## BPF Frameworks for Rust

| Framework | Description | Tradeoffs |
|-----------|-------------|-----------|
| **libbpf-rs** | Bindings to C libbpf | CO-RE support, skeleton-based, requires C toolchain |
| **aya** | Pure Rust BPF | No C toolchain needed, less mature, different API |
| **redbpf** | Rust BPF toolkit | Higher-level, more opinionated |

## execsnoop Implementations

| Implementation | Technology | Tradeoffs |
|---------------|------------|-----------|
| perf-tools | Bash + ftrace | Simple, no compilation, older kernels |
| bcc tools | Python + BCC | Requires Python, JIT compilation |
| libbpf tools | C + libbpf | CO-RE portable, compiled |
| **execsnoop-rc** | Rust + libbpf-rs | Native Rust, CO-RE portable |

---

# Decision Points

## BPF Program Approach

- **Tracepoint vs Kprobe**: Tracepoints are stable ABI; kprobes may change across kernels
  - execsnoop needs: `sched:sched_process_exec` tracepoint or `sys_execve` kprobe
- **CO-RE**: Use BTF for kernel version portability

## Data Transfer

- **PerfBuffer**: Per-CPU buffers, older API
- **RingBuffer**: Shared buffer, more efficient (kernel 5.8+)

## Output Format

Options from original:
- `-t` include timestamps
- `-n <name>` filter by process name
- `-d <secs>` duration-based tracing
- `-r` include re-execs

---

# Journal - Initial Tech Stack Review

Explored the project requirements for execsnoop-rc, a Rust port of execsnoop to libbpf-rs.

## Key Findings

1. **Original Implementation**: Brendan Gregg's [`perf-tools/execsnoop`](https://github.com/brendangregg/perf-tools/blob/master/execsnoop) is a 293-line bash script using ftrace with kprobes on execve functions.

2. **libbpf-rs Pattern**: The [`runqslower`](https://github.com/libbpf/libbpf-rs/tree/master/examples/runqslower) example demonstrates the canonical structure:
   - `build.rs` uses `SkeletonBuilder` to generate Rust from BPF C
   - `src/bpf/*.bpf.c` contains BPF program
   - `main.rs` loads skeleton, attaches programs, handles events

3. **Existing Rust Wrapper**: The [`pop-os/system76-scheduler/execsnoop`](https://github.com/pop-os/system76-scheduler/tree/master/execsnoop) is just a wrapper around `execsnoop-bpfcc`, not a native libbpf implementation.

4. **BPF Program Requirements**:
   - Hook: `sched:sched_process_exec` tracepoint or kprobe on `__x64_sys_execve`
   - Data: PID, PPID, comm, args
   - Output: PerfBuffer or RingBuffer to userspace

## Files Reviewed

- [`/home/rektide/archive/brendangregg/perf-tools/execsnoop`](/home/rektide/archive/brendangregg/perf-tools/execsnoop) - Original bash implementation
- [`/home/rektide/archive/libbpf/libbpf-rs/examples/runqslower/`](/home/rektide/archive/libbpf/libbpf-rs/examples/runqslower) - Reference libbpf-rs example
- [`/home/rektide/archive/libbpf/libbpf-rs/libbpf-rs/src/lib.rs`](/home/rektide/archive/libbpf/libbpf-rs/libbpf-rs/src/lib.rs) - API documentation
- [`/home/rektide/archive/pop-os/system76-scheduler/execsnoop/src/lib.rs`](/home/rektide/archive/pop-os/system76-scheduler/execsnoop/src/lib.rs) - Non-native Rust approach

## Next Steps

1. Create project structure following runqslower pattern
2. Write BPF program for exec tracing
3. Implement skeleton generation in build.rs
4. Build CLI with clap for options

---

# Discussion Questions

1. **Which tracepoint to use?**
   - `sched:sched_process_exec` - stable, available since kernel 4.15
   - `sys_enter_execve` - sysfs tracepoint, may miss some exec variants

2. **Argument capture limits?**
   - Original limits to 8 args by default
   - BPF stack limit is 512 bytes
   - Consider `bpf_probe_read_user_str()` for args

3. **RingBuffer vs PerfBuffer?**
   - RingBuffer requires kernel 5.8+
   - PerfBuffer has broader compatibility
   - Project targets - what kernel versions?

4. **Feature parity with original?**
   - `-r` re-exec tracking requires additional state
   - `-n` name filtering can be done in BPF or userspace
   - Time formatting: use `jiff` crate per project guidelines
