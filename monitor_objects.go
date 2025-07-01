package main

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpf -go-package=main Monitoring ebpf/monitor.c -- -I. -O2 -Wall -g

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/perf"
)

// Struct matching the eBPF event
type Event struct {
	Pid  uint32
	Comm [16]byte
}

func main() {
	// Load the compiled eBPF program
	objs := MonitoringObjects{}
	if err := LoadMonitoringObjects(&objs, nil); err != nil {
		log.Fatalf("Failed to load eBPF objects: %v", err)
	}
	defer objs.Close()

	// Attach the eBPF program to the execve syscall tracepoint
	tp, err := link.Tracepoint("syscalls", "sys_enter_execve", objs.MonitorExec, nil)
	if err != nil {
		log.Fatalf("Failed to attach tracepoint: %v", err)
	}
	defer tp.Close()

	// Open the perf buffer to read events
	rd, err := perf.NewReader(objs.Events, os.Getpagesize())
	if err != nil {
		log.Fatalf("Failed to open perf buffer: %v", err)
	}
	defer rd.Close()

	fmt.Println("eBPF program running... Press Ctrl+C to exit.")

	// Handle OS signals for graceful shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	go func() {
		var e Event
		for {
			record, err := rd.Read()
			if err != nil {
				log.Printf("Failed to read from perf buffer: %v", err)
				continue
			}

			// Parse binary data
			if err := binary.Read(bytes.NewBuffer(record.RawSample), binary.LittleEndian, &e); err != nil {
				log.Printf("Failed to decode event: %v", err)
				continue
			}

			fmt.Printf("Process Executed: PID=%d, Command=%s\n", e.Pid, string(e.Comm[:]))
		}
	}()

	<-sigChan
	fmt.Println("Exiting...")
}
