#ifndef __EXECSNOOP_H__
#define __EXECSNOOP_H__

#define ARGS_LEN 192
#define COMM_LEN 16

struct event {
    pid_t pid;
    pid_t ppid;
    uid_t uid;
    gid_t gid;
    char comm[COMM_LEN];
    char args[ARGS_LEN];
};

#endif /* __EXECSNOOP_H__ */
