package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"log"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// One journal line per decision: what ran, how it ended and how much the container wrote,
// never what it wrote.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *logBuffer) lines() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, s := range strings.Split(l.b.String(), "\n") {
		if strings.Contains(s, "decision ") {
			out = append(out, s)
		}
	}
	return out
}

func decide(t *testing.T, msg string, fn executor) (header, string) {
	t.Helper()
	buf := &logBuffer{}
	log.SetOutput(buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	uid = os.Getuid()
	slots <- t.TempDir() + "/slot"
	t.Cleanup(func() {
		select {
		case <-slots:
		case <-time.After(time.Second):
		}
	})
	c := client(t, fn)
	h := call(t, c, msg)
	io.Copy(io.Discard, c)
	deadline := time.Now().Add(2 * time.Second)
	for len(buf.lines()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	lines := buf.lines()
	if len(lines) != 1 {
		t.Fatalf("expected one decision line, got %q", lines)
	}
	return h, lines[0]
}

func TestDecisionLogCompleted(t *testing.T) {
	h, line := decide(t, good, fake)
	if h.Status != "completed" {
		t.Fatal(h.Status, h.Reason)
	}
	for _, want := range []string{"run=" + h.RunID, "package=@scope/a", "version=1.0.0-beta.3", "status=completed", "reason=-", "duration_ms=", "stdout_bytes=8", "stderr_bytes=1", "rejected_frame=0"} {
		if !strings.Contains(line, want) {
			t.Fatalf("missing %q in %q", want, line)
		}
	}
	if strings.Contains(line, "{invalid") {
		t.Fatal("raw container output in the journal: " + line)
	}
}

func TestDecisionLogOutputLimit(t *testing.T) {
	over := func(ctx context.Context, r request, tokens map[string]string, p string, h *header) ([]byte, []byte, string) {
		h.Volume = volume{Read: [2]int64{1048000, 700}, Rejected: 600000}
		return nil, nil, "OUTPUT_LIMIT"
	}
	h, line := decide(t, good, over)
	if h.Reason != "OUTPUT_LIMIT" || h.Stdout != 0 {
		t.Fatal(h.Status, h.Reason, h.Stdout)
	}
	for _, want := range []string{"status=incomplete", "reason=OUTPUT_LIMIT", "stdout_bytes=1048000", "stderr_bytes=700", "rejected_frame=600000"} {
		if !strings.Contains(line, want) {
			t.Fatalf("missing %q in %q", want, line)
		}
	}
}

func TestDecisionLogRefusedRequest(t *testing.T) {
	bad := strings.Replace(good, "@scope/a", "Evil Name", 1)
	h, line := decide(t, bad, fake)
	if h.Status != "refused" || h.Reason != "SPEC" {
		t.Fatal(h.Status, h.Reason)
	}
	if !strings.Contains(line, "reason=SPEC") || !strings.Contains(line, "package=-") || strings.Contains(line, "Evil") {
		t.Fatal("an unvalidated request field must not reach the journal: " + line)
	}
}

func TestStreamsVolume(t *testing.T) {
	var b bytes.Buffer
	for i, n := range []int{3, 1<<20 - 3, 10} {
		stream := byte(1 + i%2)
		b.Write([]byte{stream, 0, 0, 0})
		binary.Write(&b, binary.BigEndian, uint32(n))
		b.Write(bytes.Repeat([]byte{1}, n))
	}
	_, _, v, r := streams(&b)
	if r != "OUTPUT_LIMIT" || v.Read != [2]int64{3, 1<<20 - 3} || v.Rejected != 10 {
		t.Fatal(r, v)
	}
}
