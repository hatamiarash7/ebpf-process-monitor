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
	if err := writeRecord(&out, &diag, &perf.Record{RawSample: raw}); err != nil {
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
	if err := writeRecord(&out, &diag, &perf.Record{CPU: 2, LostSamples: 19}); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 || !strings.Contains(diag.String(), "lost 19 samples on CPU 2") {
		t.Fatalf("stdout %q, stderr %q", out.String(), diag.String())
	}
}
