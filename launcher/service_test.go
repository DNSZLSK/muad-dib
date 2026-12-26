package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func fake(ctx context.Context, r request, tokens map[string]string, path string, h *header) ([]byte, []byte, string) {
	zero := 0
	h.ExitCode = &zero
	return []byte("{invalid"), []byte{0xff}, ""
}
func client(t *testing.T, fn executor) *net.UnixConn {
	return clientWithLimit(t, fn, 120*time.Second)
}
func clientWithLimit(t *testing.T, fn executor, limit time.Duration) *net.UnixConn {
	t.Helper()
	l, e := net.ListenUnix("unix", &net.UnixAddr{Name: t.TempDir() + "/test", Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	c, e := net.DialUnix("unix", nil, l.Addr().(*net.UnixAddr))
	if e != nil {
		t.Fatal(e)
	}
	s, e := l.AcceptUnix()
	l.Close()
	if e != nil {
		t.Fatal(e)
	}
	go serveFor(s, fn, limit)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { c.Close() })
	return c
}
func call(t *testing.T, c *net.UnixConn, msg string) header {
	t.Helper()
	if msg != "" {
		binary.Write(c, binary.BigEndian, uint32(len(msg)))
		io.WriteString(c, msg)
		c.CloseWrite()
	}
	var n uint32
	if e := binary.Read(c, binary.BigEndian, &n); e != nil || n > 4096 {
		t.Fatal(e, n)
	}
	b := make([]byte, n)
	io.ReadFull(c, b)
	var h header
	if e := json.Unmarshal(b, &h); e != nil {
		t.Fatal(e)
	}
	return h
}
func TestSocket(t *testing.T) {
	old, oldWait := uid, frameWait
	defer func() { uid, frameWait = old, oldWait }()
	frameWait = time.Second // a client that sends nothing gets FRAME once the frame wait is over
	uid = os.Getuid() + 1
	if h := call(t, client(t, fake), ""); h.Reason != "PEER" {
		t.Fatal(h)
	}
	uid = os.Getuid()
	if h := call(t, client(t, fake), ""); h.Reason != "FRAME" {
		t.Fatal(h)
	}
	if h := call(t, client(t, fake), good); h.Reason != "CAPACITY" {
		t.Fatal(h)
	}
	slots <- t.TempDir() + "/slot"
	defer func() {
		if len(slots) > 0 {
			<-slots
		}
	}()
	c := client(t, fake)
	h := call(t, c, good)
	b := make([]byte, 9)
	io.ReadFull(c, b)
	if h.Status != "completed" || h.Stdout != 8 || h.Stderr != 1 || string(b) != "{invalid\xff" {
		t.Fatal(h)
	}
	// The completed run keeps its slot until the client closes.
	c.Close()
	waitFor(t, "slot of the completed run", func() bool { return len(slots) == 1 })
	for _, reason := range []string{"IMAGE", "RUNTIME", "SOURCE", "OUTPUT_LIMIT", "ENGINE", "CLEANUP"} {
		f := func(context.Context, request, map[string]string, string, *header) ([]byte, []byte, string) {
			return nil, nil, reason
		}
		c := client(t, f)
		if h := call(t, c, good); h.Reason != reason || h.Status == "completed" {
			t.Fatal(h)
		}
		// The answer comes before the slot is given back or kept aside; the launcher closes after.
		if _, e := io.Copy(io.Discard, c); e != nil {
			t.Fatal(reason, e)
		}
		want := 1
		if reason == "CLEANUP" {
			want = 0
		}
		if len(slots) != want {
			t.Fatal(reason, "slots:", len(slots))
		}
	}
}
func TestDisconnect(t *testing.T) {
	uid = os.Getuid()
	slots <- t.TempDir() + "/slot"
	started := make(chan struct{})
	done := make(chan struct{})
	c := client(t, func(ctx context.Context, r request, tokens map[string]string, p string, h *header) ([]byte, []byte, string) {
		close(started)
		<-ctx.Done()
		close(done)
		return nil, nil, "DISCONNECT"
	})
	binary.Write(c, binary.BigEndian, uint32(len(good)))
	io.WriteString(c, good)
	c.CloseWrite()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("start")
	}
	select {
	case <-done:
		t.Fatal("half close")
	case <-time.After(50 * time.Millisecond):
	}
	c.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("disconnect")
	}
	<-slots
}
func TestEvidence(t *testing.T) {
	base := t.TempDir()
	dir := base + "/public"
	f := base + "/boot.log"
	line := "I1121 23:46:30.140447       1 strace.go:605] [  11:  11] npm install exp X connect("
	os.WriteFile(f, []byte("private diagnostic\n"+line+"\n"), 0600)
	cid := id(32)
	if publishTrace(base, dir, cid) != "" {
		t.Fatal()
	}
	files, _ := os.ReadDir(dir)
	if len(files) != 1 {
		t.Fatal()
	}
	b, _ := os.ReadFile(filepath.Join(dir, files[0].Name()))
	if string(b) != line+"\n" {
		t.Fatal(string(b))
	}
	os.WriteFile(f, []byte(line+cid), 0600)
	if publishTrace(base, dir+"2", cid) != "" {
		t.Fatal("id")
	}
	if b, _ := os.ReadFile(dir + "2/0.log"); string(b) != line+"<container>\n" {
		t.Fatal(string(b))
	}
}
func TestSpecialSource(t *testing.T) {
	d := t.TempDir()
	name := strings.Repeat("0", 64) + ".tgz"
	p := d + "/" + name
	for _, n := range []int64{-1, 0, maxSource + 1} {
		if n < 0 {
			if e := syscall.Mkfifo(p, 0600); e != nil {
				t.Fatal(e)
			}
		} else {
			os.WriteFile(p, nil, 0600)
			os.Truncate(p, n)
		}
		if copySource(d, name, d+"/copy", os.Getuid()) == nil {
			t.Fatal(n)
		}
		os.Remove(p)
	}
}
func TestBounds(t *testing.T) {
	for _, size := range []int{1, 214, 215} {
		_, reason := decode([]byte(strings.Replace(good, "@scope/a", strings.Repeat("a", size), 1)))
		if (size > 214) != (reason != "") {
			t.Fatal(size)
		}
	}
	for _, raw := range []string{"null", "\"90000\"", "90001", "-1", "true", "{}", "[]"} {
		if _, reason := decode([]byte(strings.Replace(good, "90000", raw, 1))); reason == "" {
			t.Fatal(raw)
		}
	}
	for _, v := range []string{"./a", "../b", "x.tgz", "/file", strings.Repeat("A", 64) + ".tgz"} {
		if _, reason := decode([]byte(strings.Replace(good, "\"tarballPath\":null", fmt.Sprintf("\"tarballPath\":%q", v), 1))); reason != "SOURCE" {
			t.Fatal(v, reason)
		}
	}
}
