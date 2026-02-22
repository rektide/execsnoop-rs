#include "../common.h"

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, RING_BUF_SIZE);
} events SEC(".maps");

SEC("tp/sched/sched_process_exec")
int trace_full(void *ctx)
{
    struct event *event;
    u32 pid, ppid, uid, gid;

    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event)
        return 0;

    get_ids(&pid, &ppid, &uid, &gid);

    if (!filter(pid, ppid, uid)) {
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    __builtin_memset(event, 0, sizeof(*event));
    event->pid = pid;
    event->ppid = ppid;
    event->uid = uid;
    event->gid = gid;
    get_comm(event->comm, sizeof(event->comm));
    get_args(ctx, event->args, sizeof(event->args));

    bpf_ringbuf_submit(event, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
