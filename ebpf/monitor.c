// libbpf's helper declarations require the kernel types from <linux/bpf.h>.
#include <linux/bpf.h>

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <stdbool.h>

// CO-RE relocates these fields by name against the running kernel's BTF.
// Both supported targets use 64-bit longs and syscall argument slots.
struct task_struct {
  struct task_struct *real_parent;
  int tgid;
};
struct trace_event_raw_sys_enter {
  unsigned long args[6];
} __attribute__((preserve_access_index));
struct trace_event_raw_sys_exit {
  long ret;
} __attribute__((preserve_access_index));

#define COMMAND_LEN 128

struct event {
  int pid;
  int ppid;
  int uid;
  int retval;
  bool is_exit;
  char comm[COMMAND_LEN];
};

_Static_assert(__builtin_offsetof(struct event, comm) == 17 &&
                   sizeof(struct event) == 148,
               "update the Go decoder when changing the event layout");

struct {
  __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
  __uint(key_size, sizeof(__u32));
  __uint(value_size, sizeof(__u32));
} events SEC(".maps");

static void fill_common_fields(struct event *evt) {
  __u64 id;
  int tgid;
  struct task_struct *task;

  evt->uid = (__u32)bpf_get_current_uid_gid();

  id = bpf_get_current_pid_tgid();
  tgid = id >> 32;
  evt->pid = tgid;

  task = (struct task_struct *)bpf_get_current_task();
  evt->ppid = BPF_CORE_READ(task, real_parent, tgid);
}

SEC("tracepoint/syscalls/sys_enter_execve")
int monitor_exec_enter(struct trace_event_raw_sys_enter *ctx) {
  struct event evt = {};

  fill_common_fields(&evt);
  evt.is_exit = false;
  evt.retval = 0; // retval not available at enter

  // The `bpf_get_current_comm` helper will not show the full cmd path
  char *cmd_ptr = (char *)BPF_CORE_READ(ctx, args[0]);
  bpf_probe_read_user_str(evt.comm, sizeof(evt.comm), cmd_ptr);

  bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &evt, sizeof(evt));
  return 0;
}

SEC("tracepoint/syscalls/sys_exit_execve")
int monitor_exec_exit(struct trace_event_raw_sys_exit *ctx) {
  struct event evt = {};

  fill_common_fields(&evt);
  evt.is_exit = true;
  evt.retval = ctx->ret; // Get the return value from the exit tracepoint

  // For exit events, we might want to get the comm from the current task
  bpf_get_current_comm(&evt.comm, sizeof(evt.comm));

  bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &evt, sizeof(evt));
  return 0;
}

char _license[] SEC("license") = "GPL";
