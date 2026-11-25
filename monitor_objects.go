package main

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpf -go-package=main Monitoring ebpf/monitor.c -- -O2 -Wall -Werror -g

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/perf"
)

func main() {
	format := flag.String("format", "text", "output format: text or jsonl")
	flag.Parse()
	if *format != "text" && *format != "jsonl" {
		log.Fatalf("unsupported output format %q", *format)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Stdout, os.Stderr, *format)
	stop()
	if err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, out, diag io.Writer, format string) error {
	var objects MonitoringObjects
	if err := LoadMonitoringObjects(&objects, nil); err != nil {
		return fmt.Errorf("load eBPF objects: %w", err)
	}
	defer objects.Close()

	// Populate the per-CPU event map before either probe can emit a sample.
	rd, err := perf.NewReader(objects.Events, 8*os.Getpagesize())
	if err != nil {
		return fmt.Errorf("open perf buffer: %w", err)
	}
	defer rd.Close()
	enter, err := link.Tracepoint("syscalls", "sys_enter_execve", objects.MonitorExecEnter, nil)
	if err != nil {
		return fmt.Errorf("attach sys_enter_execve: %w", err)
	}
	defer enter.Close()
	exit, err := link.Tracepoint("syscalls", "sys_exit_execve", objects.MonitorExecExit, nil)
	if err != nil {
		return fmt.Errorf("attach sys_exit_execve: %w", err)
	}
	defer exit.Close()

	// Wake a blocked ReadInto on cancellation. Close is safe to call twice.
	done := context.AfterFunc(ctx, func() { rd.Close() })
	defer done()
	fmt.Fprintln(diag, "eBPF program running... Press Ctrl+C to exit.")
	var rec perf.Record
	for ctx.Err() == nil {
		if err := rd.ReadInto(&rec); err != nil {
			if ctx.Err() != nil && errors.Is(err, os.ErrClosed) {
				break
			}
			return fmt.Errorf("read perf buffer: %w", err)
		}
		if err := writeRecord(out, diag, &rec, format); err != nil {
			return err
		}
	}
	return nil
}
