# Process monitor

## Build and verify

- Run `make build` from the repository root. Plain `make` prints the available targets; `make clean` deletes the binary and generated bindings.
- Build on Linux with Go 1.27.4, Make, a C compiler, BPF-capable Clang, `llvm-strip`, and Linux/libbpf headers. The probe is CO-RE: generation uses the module-pinned `bpf2go` and needs neither `bpftool` nor the build host's kernel BTF.
- `monitor_objects.go` is the entrypoint and `event.go` owns decoding/output. `monitoring_bpf.go` and its embedded `monitoring_bpf.o` are generated and gitignored. The Makefile builds the package so new Go files are included automatically.
- After generation, `go test ./...` checks deterministic decoding and output tests. For a live check, run `sudo python3 scripts/smoke.py ./monitor`.

## Event format

- Change C `struct event` in `ebpf/monitor.c` and the decoder in `event.go` together. The decoder expects the 17-byte field prefix followed by a 128-byte command buffer and validates the sample length. Keep `Retval` signed for failed syscalls.
- `ENTER` reports the filename passed to `execve`. `EXIT` means the syscall returned, not that the process terminated; its `Command` is the current task name, so it need not match the entry filename.
- JSONL loss records are part of the observable output contract. Preserve `enter`, `exit`, and `loss` record types when changing event handling.
