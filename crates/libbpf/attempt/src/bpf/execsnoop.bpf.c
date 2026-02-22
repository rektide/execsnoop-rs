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
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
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

SEC("tp/sched/sched_process_exec")
int trace_sched_process_exec(void *ctx)
{
    struct event *event;
    struct task_struct *task;
    const char *args;

    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event)
        return 0;

    task = (struct task_struct *)bpf_get_current_task();

    event->pid = bpf_get_current_pid_tgid() >> 32;
    event->ppid = BPF_CORE_READ(task, real_parent, tgid);
    event->uid = bpf_get_current_uid_gid();
    event->gid = bpf_get_current_uid_gid() >> 32;

    if (!filter(event->pid, event->ppid, event->uid)) {
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    bpf_get_current_comm(&event->comm, sizeof(event->comm));

    args = (const char *)ctx;
    bpf_probe_read_user_str(&event->args, sizeof(event->args), args);

    bpf_ringbuf_submit(event, 0);

    return 0;
}

char LICENSE[] SEC("license") = "GPL";
