package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// An executor that publishes a trace for its run, like exportTrace does.
func tracing(reason string) executor {
	return func(ctx context.Context, r request, tokens map[string]string, p string, h *header) ([]byte, []byte, string) {
		zero := 0
		h.ExitCode = &zero
		os.Mkdir(traces+"/"+h.RunID, 0750)
		os.WriteFile(traces+"/"+h.RunID+"/0.log", []byte("row\n"), 0640)
		return []byte("out"), []byte("e"), reason
	}
}

func useTraces(t *testing.T) {
	old, oldWait := traces, releaseWait
	traces = t.TempDir()
	t.Cleanup(func() { traces, releaseWait = old, oldWait })
	uid = os.Getuid()
}

func send(c *net.UnixConn) {
	binary.Write(c, binary.BigEndian, uint32(len(good)))
	io.WriteString(c, good)
	c.CloseWrite()
}

// read reads one completed response exactly, without waiting for the end of the stream.
func read(t *testing.T, c *net.UnixConn) header {
	t.Helper()
	h := call(t, c, "")
	if h.Status == "completed" {
		b := make([]byte, h.Stdout+h.Stderr)
		if _, e := io.ReadFull(c, b); e != nil {
			t.Fatal(e)
		}
	}
	return h
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatal(what)
}

func gone(p string) bool { _, e := os.Stat(p); return os.IsNotExist(e) }

// The slot, and with it the trace, belongs to the run until the client closes: at most one
// published trace per slot, so no run can make the publication of another fail.
func TestSlotHeldUntilHangup(t *testing.T) {
	useTraces(t)
	slots <- t.TempDir() + "/slot"
	c := client(t, tracing(""))
	send(c)
	h := read(t, c)
	if h.Status != "completed" {
		t.Fatal(h)
	}
	time.Sleep(100 * time.Millisecond)
	if len(slots) != 0 || gone(traces+"/"+h.RunID) {
		t.Fatal("slot released before the client closed")
	}
	c.Close()
	waitFor(t, "slot not released after hangup", func() bool { return len(slots) == 1 })
	if !gone(traces + "/" + h.RunID) {
		t.Fatal("trace kept after release")
	}
	<-slots
}

// A client that never closes holds the slot for releaseWait at most.
func TestSlotReleasedAfterWait(t *testing.T) {
	useTraces(t)
	releaseWait = 200 * time.Millisecond
	slots <- t.TempDir() + "/slot"
	c := client(t, tracing(""))
	send(c)
	h := read(t, c)
	waitFor(t, "slot held past releaseWait", func() bool { return len(slots) == 1 })
	if !gone(traces + "/" + h.RunID) {
		t.Fatal("trace kept")
	}
	<-slots
}

// A run that does not complete releases at once, and its partial trace is removed.
func TestIncompleteReleasesAtOnce(t *testing.T) {
	useTraces(t)
	slots <- t.TempDir() + "/slot"
	c := client(t, tracing("TRACE_LIMIT"))
	send(c)
	h := read(t, c)
	if h.Reason != "TRACE_LIMIT" {
		t.Fatal(h)
	}
	if _, e := io.ReadAll(c); e != nil {
		t.Fatal("no end of stream: ", e)
	}
	waitFor(t, "slot", func() bool { return len(slots) == 1 })
	if !gone(traces + "/" + h.RunID) {
		t.Fatal("partial trace kept")
	}
	<-slots
}

// Two overlapping runs: closing one removes only its own trace.
func TestOverlappingRuns(t *testing.T) {
	useTraces(t)
	slots <- t.TempDir() + "/a"
	slots <- t.TempDir() + "/b"
	c1, c2 := client(t, tracing("")), client(t, tracing(""))
	send(c1)
	send(c2)
	h1, h2 := read(t, c1), read(t, c2)
	c1.Close()
	waitFor(t, "first slot", func() bool { return len(slots) == 1 })
	if !gone(traces+"/"+h1.RunID) || gone(traces+"/"+h2.RunID) {
		t.Fatal("wrong trace removed")
	}
	c2.Close()
	waitFor(t, "second slot", func() bool { return len(slots) == 2 })
	<-slots
	<-slots
}

// At start the trace directory is emptied (crash recovery), without following links.
func TestClearTraces(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	os.WriteFile(outside+"/keep", []byte("x"), 0600)
	os.MkdirAll(dir+"/run/sub", 0750)
	os.WriteFile(dir+"/run/0.log", []byte("x"), 0640)
	os.Symlink(outside, dir+"/link")
	if clearTraces(dir) != nil {
		t.Fatal("clear")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 || gone(outside+"/keep") {
		t.Fatal(entries)
	}
}

func at(offset string) string {
	return strings.Replace(good, `"offsetHours":0`, `"offsetHours":`+offset, 1)
}

// The launcher draws new canaries for every run. The client gets those of its run with the
// result; it can neither choose them nor get the same ones twice.
func TestCanariesPerRun(t *testing.T) {
	useTraces(t)
	slots <- t.TempDir() + "/slot"
	seen := map[string]bool{}
	for _, offset := range []string{"0", "72", "168", "0"} {
		var given map[string]string
		c := client(t, func(ctx context.Context, r request, tokens map[string]string, p string, h *header) ([]byte, []byte, string) {
			zero := 0
			h.ExitCode = &zero
			given = tokens
			return nil, nil, ""
		})
		h := call(t, c, at(offset))
		if h.Status != "completed" || len(h.Tokens) != len(keys) {
			t.Fatal(offset, h)
		}
		for k, v := range h.Tokens {
			if given[k] != v || v == "" || seen[v] {
				t.Fatal("not the canaries of this run: ", k)
			}
			seen[v] = true
		}
		c.Close()
		waitFor(t, "slot", func() bool { return len(slots) == 1 })
	}
	<-slots
}

// A first run that timed out (or whose client left) does not prevent the next offsets.
func TestOffsetAfterTimeout(t *testing.T) {
	useTraces(t)
	slots <- t.TempDir() + "/slot"
	slow := func(ctx context.Context, r request, tokens map[string]string, p string, h *header) ([]byte, []byte, string) {
		<-ctx.Done()
		return nil, nil, "ENGINE"
	}
	if h := call(t, clientWithLimit(t, slow, 50*time.Millisecond), good); h.Reason != "DEADLINE" || len(h.Tokens) != 0 {
		t.Fatal(h)
	}
	waitFor(t, "slot", func() bool { return len(slots) == 1 })
	c := client(t, tracing(""))
	if h := call(t, c, at("72")); h.Status != "completed" {
		t.Fatal(h)
	}
	c.Close()
	waitFor(t, "slot", func() bool { return len(slots) == 1 })
	<-slots
}
