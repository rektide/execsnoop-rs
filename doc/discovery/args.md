# Discovery: Capturing exec() Arguments in eBPF

## Table of Contents

- [The Problem](#the-problem)
- [Initial State](#initial-state)
  - [What We Had](#what-we-had)
  - [Symptoms](#symptoms)
- [Investigation Path](#investigation-path)
  - [Step 1: Understanding the Tracepoint Format](#step-1-understanding-the-tracepoint-format)
  - [Step 2: Checking sys_enter_execve](#step-2-checking-sys_enter_execve)
  - [Step 3: Reference Implementation Analysis](#step-3-reference-implementation-analysis)
- [Two Approaches](#two-approaches)
  - [Approach 1: Trace sys_enter_execve Only](#approach-1-trace-sys_enter_execve-only)
  - [Approach 2: Use Both Tracepoints](#approach-2-use-both-tracepoints)
  - [Approach 3: sched_process_exec Only (Current - Broken)](#approach-3-sched_process_exec-only-current---broken)
- [Sub-Problems and Solutions](#sub-problems-and-solutions)
  - [Sub-Problem 1: Where Are the Arguments?](#sub-problem-1-where-are-the-arguments)
  - [Sub-Problem 2: Reading User Strings from Kernel](#sub-problem-2-reading-user-strings-from-kernel)
  - [Sub-Problem 3: Argument Array vs Single String](#sub-problem-3-argument-array-vs-single-string)
  - [Sub-Problem 4: Maximum Argument Count/Size](#sub-problem-4-maximum-argument-countsize)
  - [Sub-Problem 5: Race Conditions](#sub-problem-5-race-conditions)
  - [Sub-Problem 6: Failed Execs](#sub-problem-6-failed-execs)
  - [Sub-Problem 7: comm vs filename](#sub-problem-7-comm-vs-filename)
- [Current State vs Reference](#current-state-vs-reference)
- [Recommended Fix](#recommended-fix)
  - [Option A: Simple Fix (sys_enter_execve only)](#option-a-simple-fix-sys_enter_execve-only)
  - [Option B: Robust Fix (dual tracepoints)](#option-b-robust-fix-dual-tracepoints)
- [Lessons Learned](#lessons-learned)
- [References](#references)

## The Problem

Both libbpf and aya backends were failing to capture command-line arguments for exec() syscalls. This document traces the investigation into why, and what approaches are available.

## Initial State

### What We Had

**libbpf backend** (`execsnoop.bpf.c`):
```c
SEC("tp/sched/sched_process_exec")
int trace_sched_process_exec(void *ctx)
{
    // ...
    args = (const char *)ctx;
    bpf_probe_read_user_str(&event->args, sizeof(event->args), args);
    // ...
}
```

**aya backend** (`main.rs`):
```rust
#[tracepoint]
fn sched_process_exec(ctx: TracePointContext) -> u32 {
    // ...
    let _ = bpf_probe_read_user_str_bytes(ctx.as_ptr() as *const u8, &mut event.args);
    // ...
}
```

Both trace `sched_process_exec` and attempt to read args from `ctx` directly.

### Symptoms

- aya: No args captured at all
- libbpf: Also not capturing args correctly

## Investigation Path

### Step 1: Understanding the Tracepoint Format

First, we needed to understand what data the tracepoint actually provides:

```bash
$ bpftool btf dump file /sys/kernel/btf/vmlinux format c | grep -A 20 "struct trace_event_raw_sched_process_exec"
```

Result:
```c
struct trace_event_raw_sched_process_exec {
    struct trace_entry ent;
    u32 __data_loc_filename;
    pid_t pid;
    pid_t old_pid;
    char __data[0];
};
```

**Key Discovery:** `sched_process_exec` does NOT contain command-line arguments. It only has:
- `__data_loc_filename` - the binary being executed
- `pid` - process ID
- `old_pid` - old PID (for setuid binaries)

The tracepoint fires AFTER the exec has completed - at that point, userspace memory has been replaced and the original argv is gone.

### Step 2: Checking sys_enter_execve

We then looked at what `sys_enter_execve` provides:

```c
struct trace_event_raw_sys_enter {
    struct trace_entry ent;
    long int id;
    long unsigned int args[6];  // <-- syscall arguments!
    char __data[0];
};
```

**Key Discovery:** For `sys_enter_execve`:
- `args[0]` = pointer to filename string
- `args[1]` = pointer to argv array (array of char pointers)
- `args[2]` = pointer to envp array

This fires BEFORE exec, so all userspace memory is still intact.

### Step 3: Reference Implementation Analysis

We examined the official libbpf-tools execsnoop from iovisor/bcc:

```c
SEC("tracepoint/syscalls/sys_enter_execve")
int tracepoint__syscalls__sys_enter_execve(struct syscall_trace_enter* ctx)
{
    // ...
    const char **args = (const char **)(ctx->args[1]);  // argv pointer
    const char *argp;

    // Read filename from args[0]
    ret = bpf_probe_read_user_str(event->args, ARGSIZE, (const char*)ctx->args[0]);

    // Then iterate through argv to get all arguments
    for (i = 1; i < max_args && i < total_args; i++) {
        ret = bpf_probe_read_user(&argp, sizeof(argp), &args[i]);
        if (ret < 0) break;
        // Read the actual string from argp
    }
}
```

**Key Insight:** The reference implementation uses `sys_enter_execve`, NOT `sched_process_exec`.

## Two Approaches

### Approach 1: Trace sys_enter_execve Only

Hook the syscall entry point and capture args there.

**Pros:**
- Simple - single tracepoint
- Args are guaranteed available
- Can capture full argv including all individual arguments

**Cons:**
- Fires BEFORE exec - exec might fail
- Can't tell if exec succeeded or not
- May capture attempts that never complete

**When to use:** When you want to see all exec attempts, including failures.

### Approach 2: Use Both Tracepoints

Use `sys_enter_execve` to capture args, store in map by PID, then confirm in `sched_process_exec`.

```
sys_enter_execve          sched_process_exec
       |                        |
       v                        v
  Capture args -----> [Map: pid -> args] <----- Confirm success
                              |
                              v
                         Emit event
```

**Pros:**
- Only emits events for successful execs
- Captures args from sys_enter where they exist
- Confirms success from sched_process_exec
- Can capture post-exec properties (comm changes, etc.)

**Cons:**
- More complex - two tracepoints
- Need to manage a hash map
- Need to handle cleanup (orphaned entries)
- Slight performance overhead

**When to use:** When you only want successful execs with accurate args.

### Approach 3: sched_process_exec Only (Current - Broken)

Only hook `sched_process_exec` and try to read args from ctx.

**Pros:**
- Simple - single tracepoint
- Only fires on successful exec
- No map needed

**Cons:**
- **DOES NOT WORK** - args are not available
- Userspace has been replaced by new binary

**Verdict:** This approach is fundamentally broken for capturing args.

## Sub-Problems and Solutions

### Sub-Problem 1: Where Are the Arguments?

**Investigation:**
- Initially assumed `ctx` contained args
- Checked tracepoint struct definition via BTF
- Found `sched_process_exec` only has filename, not args

**Root Cause:** The tracepoint fires after exec completes. At that point:
1. Old userspace memory has been unmapped
2. New binary's memory layout is in place
3. Original argv pointers are invalid

**Solution:** Must capture args BEFORE exec (sys_enter_execve) or store them externally.

### Sub-Problem 2: Reading User Strings from Kernel

Even when we have the right pointer, reading userspace strings from BPF has challenges:

**Challenge:** BPF helpers have size limits and safety requirements.

**Solution Options:**
1. `bpf_probe_read_user_str()` - reads until null terminator
2. `bpf_probe_read_user_str_bytes()` - aya equivalent
3. Manual byte-by-byte reading (avoid this)

**Best Practice:**
```c
// libbpf
ret = bpf_probe_read_user_str(buf, sizeof(buf), user_ptr);

// aya
let _ = bpf_probe_read_user_str_bytes(user_ptr, &mut buf);
```

### Sub-Problem 3: Argument Array vs Single String

**Challenge:** `argv` is an array of pointers, not a single contiguous string.

```
argv[0] -> "/bin/ls"
argv[1] -> "-la"
argv[2] -> "/home"
argv[3] -> NULL
```

**Approaches:**

**Option A: Flatten into single buffer**
```c
// Read each arg, append to buffer with space separator
for (i = 0; i < argc; i++) {
    read_string(argv[i], &buf[offset]);
    buf[offset + len] = ' ';
    offset += len + 1;
}
```

**Option B: Store count + individual args**
```c
struct event {
    int argc;
    char argv0[64];
    char argv1[64];
    // ...
};
```

**Option C: Variable-length encoding**
```c
// Store all args concatenated with length prefixes
// arg0_len | arg0 | arg1_len | arg1 | ...
```

**Recommendation:** Option A (flatten) is simplest and matches typical execsnoop output.

### Sub-Problem 4: Maximum Argument Count/Size

**Challenge:** Argv can be arbitrarily large. BPF has stack limits (512 bytes).

**Solutions:**
1. Hard limit on argument count (e.g., 20)
2. Hard limit on total size (e.g., 1024 bytes)
3. Use per-CPU arrays or maps for larger buffers

**Reference Implementation:**
```c
const volatile int max_args = DEFAULT_MAXARGS;
#define DEFAULT_MAXARGS 20
#define ARGSIZE 128
```

### Sub-Problem 5: Race Conditions

**Challenge:** With dual-tracepoint approach, what if:
- Process exits between sys_enter and sched_process_exec?
- Map fills up?
- Events arrive out of order?

**Solutions:**
1. Use per-PID entries with timestamps
2. Implement cleanup timer (check old entries periodically)
3. Use BPF ringbuf for ordering guarantees

### Sub-Problem 6: Failed Execs

**Challenge:** `sys_enter_execve` fires for ALL exec attempts, including ones that will fail.

**Example failures:**
- File not found (ENOENT)
- Permission denied (EACCES)
- Binary format error (ENOEXEC)

**Detection:** Only `sys_exit_execve` knows the return value.

**Design Choice:**
- If you want failures: trace sys_enter + sys_exit
- If you want only successes: trace sys_enter + sched_process_exec
- If you want simple: trace only sched_process_exec (but no args)

### Sub-Problem 7: comm vs filename

**Challenge:** `comm` (command name) != `filename` (binary path).

```
filename: /usr/bin/python3
comm:     python3
argv[0]:  /usr/bin/python3
```

**Additionally:**
- `comm` is truncated to 16 chars
- `comm` can be changed by the process via `prctl(PR_SET_NAME)`
- `filename` is what was passed to exec

**Current Implementation:**
- Uses `bpf_get_current_comm()` for comm field
- Ignores filename from tracepoint

**Enhancement Opportunity:**
- Capture filename from `ctx->args[0]` (for sys_enter_execve)
- Or use `__data_loc_filename` from `sched_process_exec`

## Current State vs Reference

| Aspect | Our Implementation | Reference (libbpf-tools) |
|--------|-------------------|-------------------------|
| Tracepoint | `sched_process_exec` | `sys_enter_execve` |
| Args available? | No | Yes |
| Comm capture | Yes | Yes |
| Filename capture | No | Yes (args[0]) |
| Success filtering | Built-in | Requires sched_process_exec or sys_exit |
| Map usage | None | Hash map for tracking |

## Recommended Fix

### Option A: Simple Fix (sys_enter_execve only)

Switch to `sys_enter_execve` and accept that we'll see failed exec attempts:

**libbpf:**
```c
SEC("tracepoint/syscalls/sys_enter_execve")
int trace_sys_enter_execve(struct syscall_trace_enter *ctx)
{
    // Read filename from args[0]
    bpf_probe_read_user_str(&event->args, sizeof(event->args), (const char *)ctx->args[0]);
    
    // Optionally read argv from args[1] and iterate
}
```

**aya:**
```rust
#[tracepoint]
fn sys_enter_execve(ctx: TracePointContext) -> u32 {
    // ctx layout: ent, id, args[6]
    // args[0] = filename pointer
    // args[1] = argv pointer
}
```

### Option B: Robust Fix (dual tracepoints)

Implement both tracepoints with a hash map:

```c
// Map to store args temporarily
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, pid_t);
    __type(value, struct event);
} pending SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_execve")
int sys_enter_execve(...)
{
    // Store args in map by PID
}

SEC("tp/sched/sched_process_exec")
int sched_process_exec(...)
{
    // Lookup args by PID
    // Emit complete event
    // Delete from map
}
```

## Lessons Learned

1. **Always verify tracepoint contents** - Don't assume what data is available
2. **Check reference implementations** - libbpf-tools is the gold standard
3. **Understand timing** - Before vs after exec matters enormously
4. **BPF has limits** - Stack size, instruction count, helper limitations
5. **Userspace vs kernel memory** - Must use probe_read helpers for userspace
6. **Trade-offs exist** - Simplicity vs accuracy vs completeness

## References

- [libbpf-tools execsnoop](https://github.com/iovisor/bcc/blob/master/libbpf-tools/execsnoop.bpf.c)
- [Linux tracepoint documentation](https://www.kernel.org/doc/html/latest/trace/events.html)
- [BPF helper functions](https://man7.org/linux/man-pages/man7/bpf-helpers.7.html)
