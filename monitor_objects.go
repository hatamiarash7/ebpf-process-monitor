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
	PID       uint32
	PPID      uint32
	UID       uint32
	RET_VALUE uint32
	IS_EXIT   bool
	Comm      [128]byte
}

func main() {
	// Load the compiled eBPF program
	objects := MonitoringObjects{}
	if err := LoadMonitoringObjects(&objects, nil); err != nil {
		log.Fatalf("Failed to load eBPF objects: %v", err)
	}
	defer objects.Close()

	// Attach the eBPF program to the execve syscall tracepoint
	tp, err := link.Tracepoint("syscalls", "sys_enter_execve", objects.MonitorExecEnter, nil)
	if err != nil {
		log.Fatalf("Failed to attach tracepoint: %v", err)
	}
	defer tp.Close()

	// Open the perf buffer to read events
	rd, err := perf.NewReader(objects.Events, os.Getpagesize())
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

			fmt.Printf("Process Executed: PID=%d, PPID=%d, UID=%d, RET=%d, EX=%v Command=%s\n", e.PID, e.PPID, e.UID, e.RET_VALUE, e.IS_EXIT, string(e.Comm[:]))
		}
	}()

	<-sigChan
	fmt.Println("Exiting...")
}
