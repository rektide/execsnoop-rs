#ifndef __EXECSNOOP_H__
#define __EXECSNOOP_H__

#define ARGS_LEN 192
#define COMM_LEN 16

struct event {
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __u32 gid;
    char comm[COMM_LEN];
    char args[ARGS_LEN];
};

#endif /* __EXECSNOOP_H__ */
