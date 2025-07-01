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
	PID    uint32
	PPID   uint32
	UID    uint32
	Retval int32 // It should be int32 since syscall returns can be negative
	IsExit bool
	Comm   [128]byte
}

func main() {
	// Load the compiled eBPF program
	objects := MonitoringObjects{}
	if err := LoadMonitoringObjects(&objects, nil); err != nil {
		log.Fatalf("Failed to load eBPF objects: %v", err)
	}
	defer objects.Close()

	// Attach the eBPF program to both enter and exit tracepoints
	tpEnter, err := link.Tracepoint("syscalls", "sys_enter_execve", objects.MonitorExecEnter, nil)
	if err != nil {
		log.Fatalf("Failed to attach enter tracepoint: %v", err)
	}
	defer tpEnter.Close()

	tpExit, err := link.Tracepoint("syscalls", "sys_exit_execve", objects.MonitorExecExit, nil)
	if err != nil {
		log.Fatalf("Failed to attach exit tracepoint: %v", err)
	}
	defer tpExit.Close()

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

			// Format the output based on whether it's an exit event
			if e.IsExit {
				fmt.Printf("EXIT: PID=%d, PPID=%d, UID=%d, Retval=%d, Command=%s\n",
					e.PID, e.PPID, e.UID, e.Retval, string(bytes.TrimRight(e.Comm[:], "\x00")))
			} else {
				fmt.Printf("ENTER: PID=%d, PPID=%d, UID=%d, Command=%s\n",
					e.PID, e.PPID, e.UID, string(bytes.TrimRight(e.Comm[:], "\x00")))
			}
		}
	}()

	<-sigChan
	fmt.Println("Exiting...")
}
