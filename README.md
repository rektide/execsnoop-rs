# execsnoop-rc

> Rust port of perf-tools' execsnoop

A library and binaries for tracing exec() syscalls using eBPF.

## Crates

### Core

| Crate | Description |
|-------|-------------|
| `execsnoop-event` | Event struct (no_std), shared by all backends |
| `execsnoop-backend` | Backend trait definition |
| `execsnoop-any` | Runtime backend selection (enum wrapper) |

### libbpf Backend (C BPF + Rust userspace)

| Crate | Description |
|-------|-------------|
| `execsnoop-libbpf-attempt` | BPF program using libbpf-rs with 6 profiles |

### aya Backend (Pure Rust BPF)

| Crate | Description |
|-------|-------------|
| `execsnoop-aya-common` | Shared types for eBPF/userspace |
| `execsnoop-aya-ebpf` | BPF program in Rust using aya-ebpf |
| `execsnoop-aya-attempt` | Userspace library using aya |

### Applications

| Crate | Description |
|-------|-------------|
| `execsnoop` | Unified CLI with runtime backend selection |
| `execsnoopd` | Daemon with papaya maps, Unix socket |
| `execsnoopctl` | CLI to query execsnoopd |

---

## `execsnoop` (Unified CLI)

```bash
# Default (libbpf backend)
sudo ./execsnoop

# Switch backend at runtime
sudo ./execsnoop --backend aya
sudo ./execsnoop --backend libbpf

# Custom memlock for aya
sudo ./execsnoop --backend aya --memlock 8388608
```

## `execsnoopd`

> A user-usable json-lines logging daemon for execsnoop

| Option | Description |
|--------|-------------|
| `--user-file` | File to append into in user runtime directory |
| `--socket` | Unix socket path (default: `/run/execsnoopd.sock`) |

- Two levels of `papaya` maps: `uid -> pid -> process info`
- Uses `SO_PEERCRED` to identify connecting user

## `execsnoopctl`

| Command | Description |
|---------|-------------|
| `list` | List all active processes for user |
| `dep <pid>` | Print dependency chain for a given pid |

## BPF Profiles

The libbpf backend supports 6 profiles for different payload sizes:

| Profile | pid | ppid | uid | gid | comm | args | Size |
|---------|-----|------|-----|-----|------|------|------|
| base | ✓ | ✓ | | | | | 8 bytes |
| user | ✓ | ✓ | ✓ | ✓ | | | 16 bytes |
| comm | ✓ | ✓ | | | ✓ | | 24 bytes |
| comm_user | ✓ | ✓ | ✓ | ✓ | ✓ | | 32 bytes |
| args | ✓ | ✓ | | | ✓ | ✓ | 88 bytes |
| full | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 96 bytes |

Configure sizes at build time:
```bash
EXECSNOOP_COMM_LEN=32 EXECSNOOP_ARGS_LEN=128 cargo build --release
```

## Building

### libbpf-rs version

```bash
cargo build --release
```

Requires: `libelf-dev`, `libbpf-dev`, `clang`

### aya version

```bash
# Install bpf-linker
cargo install bpf-linker

# Install nightly toolchain with rust-src
rustup toolchain install nightly --component rust-src

cargo build -p execsnoop --no-default-features --features aya --release
```

## Architecture

```
┌─────────────────┐     RingBuffer      ┌──────────────────┐
│   BPF Program   │ ──────────────────▶ │   Userspace      │
│ (tracepoint)    │                     │   Binary         │
└─────────────────┘                     └──────────────────┘

execsnoopd:
┌─────────────────┐     RingBuffer      ┌──────────────────┐
│   BPF Program   │ ──────────────────▶ │   Daemon         │
│                 │                     │  (papaya maps)    │
└─────────────────┘                     │        │         │
                                        │  Unix Socket     │
                                        │        │         │
                                        └────────┼─────────┘
                                                 │
                                        ┌────────▼────────┐
                                        │  execsnoopctl   │
                                        └─────────────────┘
```

## Protocol

execsnoopd ↔ execsnoopctl communicate via line-based JSON over Unix socket:

```
Request:  list
Response: {"success":true,"data":[[pid,ppid,"comm","args"],...]}

Request:  dep 1234
Response: {"success":true,"data":[ppid,grandparent,...]}
```

## License

MIT
