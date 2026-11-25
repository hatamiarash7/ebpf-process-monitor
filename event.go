package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"unicode"
	"unicode/utf8"

	"github.com/cilium/ebpf/perf"
)

// event is the packed field prefix of struct event in ebpf/monitor.c.
// C tail padding and perf's alignment bytes may follow the command.
type event struct {
	PID, PPID, UID uint32
	Retval         int32
	IsExit         bool
	Command        string
}

type outputRecord struct {
	Type    string `json:"type"`
	PID     uint32 `json:"pid"`
	PPID    uint32 `json:"ppid"`
	UID     uint32 `json:"uid"`
	Retval  *int32 `json:"retval,omitempty"`
	Command string `json:"command"`
}

type lossRecord struct {
	Type        string `json:"type"`
	CPU         int    `json:"cpu"`
	LostSamples uint64 `json:"lost_samples"`
}

func decodeEvent(raw []byte) (event, error) {
	const commEnd = 17 + 128
	if len(raw) < commEnd {
		return event{}, fmt.Errorf("short execve sample: got %d bytes, need %d", len(raw), commEnd)
	}
	comm, _, _ := bytes.Cut(raw[17:commEnd], []byte{0})
	le := binary.LittleEndian
	return event{le.Uint32(raw), le.Uint32(raw[4:]), le.Uint32(raw[8:]), int32(le.Uint32(raw[12:])), raw[16] != 0, string(comm)}, nil
}

func writeRecord(out, diag io.Writer, r *perf.Record, format string) error {
	if r.LostSamples != 0 {
		if format == "jsonl" {
			return json.NewEncoder(out).Encode(lossRecord{"loss", r.CPU, r.LostSamples})
		}
		_, err := fmt.Fprintf(diag, "lost %d samples on CPU %d\n", r.LostSamples, r.CPU)
		return err
	}
	e, err := decodeEvent(r.RawSample)
	if err != nil {
		return err
	}
	if format == "jsonl" {
		record := outputRecord{Type: "enter", PID: e.PID, PPID: e.PPID, UID: e.UID, Command: e.Command}
		if e.IsExit {
			record.Type = "exit"
			record.Retval = &e.Retval
		}
		return json.NewEncoder(out).Encode(record)
	}
	command := e.Command
	if !utf8.ValidString(command) || bytes.IndexFunc([]byte(command), func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		command = strconv.QuoteToASCII(command)
	}
	if e.IsExit {
		_, err = fmt.Fprintf(out, "EXIT: PID=%d, PPID=%d, UID=%d, Retval=%d, Command=%s\n", e.PID, e.PPID, e.UID, e.Retval, command)
	} else {
		_, err = fmt.Fprintf(out, "ENTER: PID=%d, PPID=%d, UID=%d, Command=%s\n", e.PID, e.PPID, e.UID, command)
	}
	return err
}
