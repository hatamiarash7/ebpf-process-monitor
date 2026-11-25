# Process monitor

## Build and verify

- Run `make build` from the repository root. Plain `make` runs `clean` and deletes the binary and generated bindings.
- Build on Linux with readable kernel BTF at `/sys/kernel/btf/vmlinux`, `bpftool`, a BPF-capable Clang, `llvm-strip`, and libbpf headers. `make build` generates `ebpf/vmlinux.h` before `go generate`; the directive in `monitor_objects.go` runs the module’s pinned `bpf2go` via `go run`, so no separate install is needed.
- `monitor_objects.go` is the hand-written entrypoint. `monitoring_bpf.go` and its embedded `monitoring_bpf.o` are generated and gitignored. If you split the Go code into more files, update the Makefile: its build command names the two Go files explicitly.
- After generation, `go test ./...` checks compilation; there are no test files. For a live check, run `sudo ./monitor` and invoke `/bin/true` in another terminal to trigger both tracepoints.

## Event format

- Change C `struct event` in `ebpf/monitor.c` and Go `Event` in `monitor_objects.go` together. Go decodes perf samples with little-endian `binary.Read` in field order; match field widths and any internal C padding explicitly. Keep `Retval` signed for failed syscalls.
- `ENTER` reports the filename passed to `execve`. `EXIT` means the syscall returned, not that the process terminated; its `Command` is the current task name, so it need not match the entry filename.
