# eBPF Process Monitor

Watch `execve` calls across a Linux host. `ENTER` shows the filename a task tried to execute; `EXIT` shows whether that syscall succeeded. An `EXIT` is **not** a process termination. This tool traces `execve`, not `execveat`, forks, or the full process lifecycle.

![Example terminal output from the process monitor](.github/sc.png)

## Build and run

Install [Go 1.27.4](https://go.dev/dl/) and the native build tools. On Debian or Ubuntu:

```bash
sudo apt-get install build-essential clang llvm libbpf-dev linux-libc-dev
make build
sudo ./monitor
```

Run `/bin/true` in another terminal. You should see a pair like this:

```text
ENTER: PID=1234, PPID=1000, UID=1000, Command=/bin/true
EXIT: PID=1234, PPID=1000, UID=1000, Retval=0, Command=true
```

The build runs the module-pinned `bpf2go`, then embeds its compiled probe in `monitor`. You do not need `bpftool`, a separate generator installation, or access to the build machine’s kernel BTF. To cross-build `monitor-arm64` from Linux amd64, use `make build-arm64`.

**Runtime requirements:** a Linux kernel with BTF (`/sys/kernel/btf/vmlinux`), the `sys_enter_execve` and `sys_exit_execve` tracepoints, mounted tracefs, and permission to load BPF programs and open perf events. The compiler and headers are not required on the tracing host. Linux amd64 and arm64 are build targets; a live capture was verified on Debian Linux 6.12.118 amd64. That is a tested kernel, not a universal minimum.

## Read the event stream

Use `sudo ./monitor --format jsonl` for one JSON object per stdout line. Startup messages and errors go to stderr. Example records:

```jsonl
{"type":"enter","pid":1234,"ppid":1000,"uid":1000,"command":"/bin/true"}
{"type":"exit","pid":1234,"ppid":1000,"uid":1000,"retval":0,"command":"true"}
{"type":"exit","pid":1235,"ppid":1000,"uid":1000,"retval":-2,"command":"sh"}
{"type":"loss","cpu":0,"lost_samples":19}
```

- `pid` and `ppid` are host thread-group IDs. On entry, `command` is the filename argument, not a resolved path or argument list. It may be relative, truncated to 127 bytes, or empty if the kernel could not read it.
- On return, `command` is the current task name. `retval` is signed: `0` means success, and `-2` means `ENOENT` (no such file or directory). Concurrent events can interleave; adjacent lines need not belong to one call.
- A `loss` record means the per-CPU perf buffer overflowed. Text mode warns on stderr instead. Capture continues, but the stream is incomplete. A slow output consumer can increase losses. Text mode escapes non-printable characters; JSON replaces invalid UTF-8 with the Unicode replacement character.

## Run in Docker

The multi-stage [Dockerfile](Dockerfile) builds a static binary and copies it into `scratch`. The image defaults to a non-root UID and needs no network. For host tracing, [Compose](docker-compose.yml) explicitly selects root, drops all capabilities, adds `BPF` and `PERFMON`, and mounts tracefs read-only:

```bash
docker compose up --build
```

If `open perf buffer` fails with `permission denied`, check the host’s perf policy, seccomp profile, and available capabilities. On the tested host (`perf_event_paranoid=3`), capture required `SYS_ADMIN` as well. If that broader capability is acceptable, use the following profile. Neither host PID namespace sharing nor `--privileged` was needed:

```bash
docker build -t process-monitor:local .
docker run --rm --read-only --network none --user 0:0 \
  --cap-drop ALL --cap-add BPF --cap-add PERFMON --cap-add SYS_ADMIN \
  --security-opt no-new-privileges:true \
  -v /sys/kernel/tracing:/sys/kernel/tracing:ro \
  process-monitor:local --format jsonl
```

If attachment reports a missing tracepoint, check `/sys/kernel/tracing/events/syscalls/` on the host. A container uses the host kernel; rebuilding the image cannot supply missing tracepoints or runtime BTF.

## Development and releases

```bash
make check build                # Generate, check formatting, vet, test, and build
go test -race ./...             # Run after generation
sudo python3 scripts/smoke.py ./monitor
```

The smoke test executes a known filename and checks both JSONL records for that PID and clean shutdown. CI is configured to build and test on amd64 and arm64, build the container, and run `govulncheck`. Live tracing is opt-in via the `live_smoke` workflow-dispatch input.

For contributions, open a focused pull request with the checks you ran. For a [bug report](https://github.com/hatamiarash7/ebpf-process-monitor/issues), include the command, architecture, kernel version, and error. For releases, use `vMAJOR.MINOR.PATCH` tags: treat incompatible CLI or JSONL schema changes as breaking changes, new compatible features as minor, and fixes as patches.

Inspired by [Building a Real-Time Process Monitor](https://ebpfchirp.substack.com/p/building-a-real-time-process-monitor). Licensed under the [GNU GPL v2](LICENSE).
