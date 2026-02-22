#ifndef __COMMON_H__
#define __COMMON_H__

#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define COMM_LEN CONFIG_COMM_LEN
#define ARGS_LEN CONFIG_ARGS_LEN

#define RING_BUF_SIZE (256 * 1024)

const volatile pid_t targ_pid = 0;
const volatile pid_t targ_ppid = 0;
const volatile uid_t targ_uid = 0;

struct event {
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __u32 gid;
    char comm[COMM_LEN];
    char args[ARGS_LEN];
};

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

static __always_inline void get_ids(u32 *pid, u32 *ppid, u32 *uid, u32 *gid)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    *pid = bpf_get_current_pid_tgid() >> 32;
    *ppid = BPF_CORE_READ(task, real_parent, tgid);
    *uid = bpf_get_current_uid_gid();
    *gid = bpf_get_current_uid_gid() >> 32;
}

static __always_inline void get_comm(char *comm, size_t len)
{
    bpf_get_current_comm(comm, len);
}

static __always_inline void get_args(void *ctx, char *args, size_t len)
{
    const char *args_ptr = (const char *)ctx;
    bpf_probe_read_user_str(args, len, args_ptr);
}

#endif
