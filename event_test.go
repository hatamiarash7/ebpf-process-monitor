package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/cilium/ebpf/perf"
)

func TestFailedExec(t *testing.T) {
	// C sample with signed -2 (ENOENT), NUL-terminated comm and tail padding.
	raw := make([]byte, 148)
	copy(raw, []byte{1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xfe, 0xff, 0xff, 0xff, 1})
	copy(raw[17:], "sh\nname\x00unused")
	var out, diag bytes.Buffer
	if err := writeRecord(&out, &diag, &perf.Record{RawSample: raw}, "text"); err != nil {
		t.Fatal(err)
	}
	if want := "EXIT: PID=1, PPID=2, UID=3, Retval=-2, Command=\"sh\\nname\"\n"; out.String() != want {
		t.Errorf("got %q; want %q", out.String(), want)
	}
	if _, err := decodeEvent(raw[:144]); err == nil {
		t.Fatal("accepted a truncated sample")
	}
}

func TestLostSamples(t *testing.T) {
	var out, diag bytes.Buffer
	if err := writeRecord(&out, &diag, &perf.Record{CPU: 2, LostSamples: 19}, "text"); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 || !strings.Contains(diag.String(), "lost 19 samples on CPU 2") {
		t.Fatalf("stdout %q, stderr %q", out.String(), diag.String())
	}
}

func TestJSONOutput(t *testing.T) {
	raw := make([]byte, 148)
	raw[16] = 1
	raw[12] = 0xfe
	raw[13] = 0xff
	raw[14] = 0xff
	raw[15] = 0xff
	copy(raw[17:], "name\x00")
	var out, diag bytes.Buffer
	if err := writeRecord(&out, &diag, &perf.Record{RawSample: raw}, "jsonl"); err != nil {
		t.Fatal(err)
	}
	if want := `{"type":"exit","pid":0,"ppid":0,"uid":0,"retval":-2,"command":"name"}` + "\n"; out.String() != want {
		t.Errorf("got %q; want %q", out.String(), want)
	}
	out.Reset()
	if err := writeRecord(&out, &diag, &perf.Record{LostSamples: 5}, "jsonl"); err != nil || out.String() != "{\"type\":\"loss\",\"cpu\":0,\"lost_samples\":5}\n" {
		t.Fatalf("loss on CPU zero: %s (%v)", &out, err)
	}
}
