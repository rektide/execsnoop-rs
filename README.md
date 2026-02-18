# execsnoop-rs

> Rust port of perf-tools' execsnoop to libbpf-rs

A library and binaries

# `execsnooprs`

> General use binary

# `execsnoopd`

> A user-usable json-lines logging daemon for execsnoop

| option      | description                                   |
| ----------- | --------------------------------------------- |
| `user-file` | file to append into in user runtime directory |

- two levels of `papaya` maps that go from uid -> pid -> parent pid

# `execsnoopctl`

| commands | description                                      |
| -------- | ------------------------------------------------ |
| `list`   | list all active processes for user               |
| `dep`    | print dependency or dependencies for a given pid |

These commands need to query the execsnoopd server. The server needs awareness of what user is querying them and to filter results.
