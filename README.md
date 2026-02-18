# execsnoop-rc

> Rust port of perf-tools' execsnoop

A library and binaries for tracing exec() syscalls using eBPF.

## Crates

### libbpf-rs Implementation (C BPF + Rust userspace)

| Crate | Description | Status |
|-------|-------------|--------|
| `execsnoop-rs` | Library with BPF program using libbpf-rs | ✅ Complete |
| `execsnoop-rs-bin` | Simple binary, outputs JSON lines | ✅ Complete |
| `execsnoopd` | Daemon with papaya maps, Unix socket | ✅ Complete |
| `execsnoopctl` | CLI to query execsnoopd | ✅ Complete |

### aya Implementation (Pure Rust BPF)

| Crate | Description | Status |
|-------|-------------|--------|
| `execsnoop-aya-common` | Shared Event struct (no_std) | ✅ Complete |
| `execsnoop-aya-ebpf` | BPF program in Rust using aya-ebpf | ✅ Complete |
| `execsnoop-aya` | Userspace binary using aya | ✅ Complete |

---

## `execsnoop-rs-bin`

> Simple binary that prints exec events as JSON lines

```bash
sudo ./execsnoop-rs-bin
{"pid":1234,"ppid":1,"uid":1000,"gid":1000,"comm":"ls","args":"-la"}
```

## `execsnoop-aya`

> Pure Rust implementation (BPF + userspace) using aya

```bash
sudo ./execsnoop-aya
{"pid":1234,"ppid":1,"uid":1000,"gid":1000,"comm":"ls","args":"-la"}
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

cargo build -p execsnoop-aya --release
```

## Architecture

```
┌─────────────────┐     RingBuffer      ┌──────────────────┐
│   BPF Program   │ ──────────────────▶ │   Userspace      │
│ (tracepoint)    │                     │   Binary         │
└─────────────────┘                     └──────────────────┘

execsnoopd:
┌─────────────────┐    PerfEventArray   ┌──────────────────┐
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
