#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

#define TASK_COMM_LEN 128

struct event
{
    int pid;
    int ppid;
    int uid;
    int retval;
    bool is_exit;
    char comm[TASK_COMM_LEN];
};

struct
{
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
} events SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_execve")
int monitor_exec(struct trace_event_raw_sys_enter *ctx)
{
    u64 id;
    pid_t tgid;
    struct event evt = {};
    struct task_struct *task;

    evt.uid = (u32)bpf_get_current_uid_gid();

    id = bpf_get_current_pid_tgid();
    tgid = id >> 32;
    evt.pid = tgid;

    task = (struct task_struct *)bpf_get_current_task();
    evt.ppid = BPF_CORE_READ(task, real_parent, tgid);

    char *cmd_ptr = (char *)BPF_CORE_READ(ctx, args[0]);
    bpf_probe_read_str(&evt.comm, sizeof(evt.comm), cmd_ptr);

    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &evt, sizeof(evt));
    return 0;
}

char _license[] SEC("license") = "GPL";