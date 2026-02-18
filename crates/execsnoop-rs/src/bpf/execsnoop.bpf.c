#include "vmlinux.h"
#include "execsnoop.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

const volatile pid_t targ_pid = 0;
const volatile pid_t targ_ppid = 0;
const volatile uid_t targ_uid = 0;

struct event _event = {0};

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __type(key, u32);
    __type(value, u32);
} events SEC(".maps");

static __always_inline bool filter(pid_t pid, pid_t ppid, uid_t uid)
{
    if (targ_pid && targ_pid != pid)
        return false;
    if (targ_ppid && targ_ppid != ppid)
        return false;
    if (targ_uid && targ_uid != uid)
        return false;
    return true;
}

static __always_inline int handle_exec(struct pt_regs *ctx)
{
    struct event event = {};
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    
    event.pid = bpf_get_current_pid_tgid() >> 32;
    event.ppid = BPF_CORE_READ(task, real_parent, tgid);
    event.uid = bpf_get_current_uid_gid();
    event.gid = bpf_get_current_uid_gid() >> 32;
    
    if (!filter(event.pid, event.ppid, event.uid))
        return 0;
    
    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    
    const char __user *args = (const char __user *)PT_REGS_PARM2(ctx);
    bpf_probe_read_user_str(&event.args, sizeof(event.args), args);
    
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &event, sizeof(event));
    
    return 0;
}

SEC("tp/sched/sched_process_exec")
int trace_sched_process_exec(struct trace_event_raw_sched_process_exec *ctx)
{
    struct event event = {};
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    
    event.pid = bpf_get_current_pid_tgid() >> 32;
    event.ppid = BPF_CORE_READ(task, real_parent, tgid);
    event.uid = bpf_get_current_uid_gid();
    event.gid = bpf_get_current_uid_gid() >> 32;
    
    if (!filter(event.pid, event.ppid, event.uid))
        return 0;
    
    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    
    const char __user *args = (const char __user *)ctx->__data;
    bpf_probe_read_user_str(&event.args, sizeof(event.args), args);
    
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &event, sizeof(event));
    
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
