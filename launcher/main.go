package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var traces = "/var/lib/muaddib-launcher-traces"

// releaseWait bounds how long a completed run keeps its slot (and its published trace)
// waiting for the client to close the connection after reading the trace.
var releaseWait = 60 * time.Second

// frameWait bounds the wait for the request frame after the connection: a busy client (the
// monitor parsing a trace) may write it late. With a longer wait, connections stay pending
// longer, hence the bound maxClients and its distinct refusal (accept).
var frameWait = 30 * time.Second

const maxClients = 16

// clearTraces empties the trace directory at start: a trace left by a crash has no client.
// RemoveAll does not follow symbolic links.
func clearTraces(dir string) error {
	entries, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	for _, x := range entries {
		if e := os.RemoveAll(dir + "/" + x.Name()); e != nil {
			return e
		}
	}
	return nil
}

// awaitHangup waits until the client fully closes the connection (EPOLLHUP), at most d.
func awaitHangup(c *net.UnixConn, d time.Duration) {
	ep, e := syscall.EpollCreate1(syscall.EPOLL_CLOEXEC)
	if e != nil {
		return
	}
	defer syscall.Close(ep)
	raw, e := c.SyscallConn()
	if e != nil {
		return
	}
	if raw.Control(func(fd uintptr) {
		e = syscall.EpollCtl(ep, syscall.EPOLL_CTL_ADD, int(fd), &syscall.EpollEvent{Events: syscall.EPOLLHUP | syscall.EPOLLERR})
	}) != nil || e != nil {
		return
	}
	events := make([]syscall.EpollEvent, 1)
	for end := time.Now().Add(d); time.Now().Before(end); {
		n, e := syscall.EpollWait(ep, events, int(min(250*time.Millisecond, time.Until(end)+time.Millisecond)/time.Millisecond))
		if e == syscall.EINTR {
			continue
		}
		if e != nil || n > 0 {
			return
		}
	}
}

var dns string
var uid int
var slots = make(chan string, 7)

type header struct {
	V        int               `json:"v"`
	RunID    string            `json:"runId"`
	Status   string            `json:"status"`
	Reason   string            `json:"reason"`
	Duration int64             `json:"durationMs"`
	ExitCode *int              `json:"exitCode"`
	Stdout   int               `json:"stdout"`
	Stderr   int               `json:"stderr"`
	Tokens   map[string]string `json:"tokens"`
	Volume   volume            `json:"-"`
}

func peer(c *net.UnixConn) int {
	raw, e := c.SyscallConn()
	if e != nil {
		return -1
	}
	id := -1
	raw.Control(func(fd uintptr) {
		p, e := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if e == nil {
			id = int(p.Uid)
		}
	})
	return id
}

// A request ends with shutdown(SHUT_WR). EPOLLHUP signals full disconnect.
func watch(c *net.UnixConn, ctx context.Context, cancel context.CancelFunc) {
	ep, e := syscall.EpollCreate1(syscall.EPOLL_CLOEXEC)
	if e != nil {
		cancel()
		return
	}
	defer syscall.Close(ep)
	raw, e := c.SyscallConn()
	if e != nil {
		cancel()
		return
	}
	if raw.Control(func(fd uintptr) {
		e = syscall.EpollCtl(ep, syscall.EPOLL_CTL_ADD, int(fd), &syscall.EpollEvent{Events: syscall.EPOLLHUP | syscall.EPOLLERR})
	}) != nil || e != nil {
		cancel()
		return
	}
	events := make([]syscall.EpollEvent, 1)
	for ctx.Err() == nil {
		n, e := syscall.EpollWait(ep, events, 250)
		if e == syscall.EINTR {
			continue
		}
		if e != nil || n > 0 {
			cancel()
			return
		}
	}
}

// An executor receives the canaries of its run. They are drawn here for every run, never
// taken from the request: the client only gets them back with a completed result.
type executor func(context.Context, request, map[string]string, string, *header) ([]byte, []byte, string)

func serve(c *net.UnixConn, run executor) {
	serveFor(c, run, 120*time.Second)
}
func serveFor(c *net.UnixConn, run executor, limit time.Duration) {
	defer c.Close()
	start := time.Now()
	h := header{V: 1, RunID: id(16), Status: "refused", Reason: "PEER"}
	var out, err []byte
	var r request
	accepted := false
	sent := false
	respond := func() {
		if sent {
			return
		}
		sent = true
		h.Duration = time.Since(start).Milliseconds()
		h.Stdout = len(out)
		h.Stderr = len(err)
		logDecision(h, r, accepted, int64(len(out)), int64(len(err)))
		b, _ := json.Marshal(h)
		if len(b) > 4096 {
			return
		}
		c.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if binary.Write(c, binary.BigEndian, uint32(len(b))) == nil {
			c.Write(b)
			c.Write(out)
			c.Write(err)
		}
	}
	defer respond()
	if peer(c) != uid {
		return
	}
	c.SetReadDeadline(start.Add(frameWait))
	r, reason := frame(c)
	if reason != "" {
		h.Reason = reason
		return
	}
	accepted = true
	var slot string
	select {
	case slot = <-slots:
	default:
		h.Status = "busy"
		h.Reason = "CAPACITY"
		return
	}
	// The published trace belongs to the slot: a completed run keeps both until the client
	// has read the trace and closed (releaseWait at most), then the trace is removed before
	// the slot is reused. At most one trace per slot exists, by construction.
	defer func() {
		respond()
		if h.Status == "completed" {
			awaitHangup(c, releaseWait)
		}
		if os.RemoveAll(traces+"/"+h.RunID) != nil || h.Reason == "CLEANUP" || os.RemoveAll(slot) != nil {
			log.Print("slot quarantined ", filepath.Base(slot))
			return
		}
		slots <- slot
	}()
	if os.Mkdir(slot, 0700) != nil {
		h.Reason = "CLEANUP"
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), min(limit, time.Duration(r.Timeout)*time.Millisecond))
	defer cancel()
	go watch(c, ctx, cancel)
	tokens := canaries()
	out, err, h.Reason = run(ctx, r, tokens, slot, &h)
	h.Status = "incomplete"
	if h.Reason == "CLEANUP" {
		return
	}
	if ctx.Err() != nil {
		h.ExitCode = nil
		out = nil
		err = nil
		if ctx.Err() == context.DeadlineExceeded {
			h.Status = "timeout"
			h.Reason = "DEADLINE"
		} else {
			h.Reason = "DISCONNECT"
		}
	} else if h.Reason == "" {
		h.Status = "completed"
		h.Tokens = tokens
	} else if h.Reason == "SOURCE" || h.Reason == "IMAGE" || h.Reason == "RUNTIME" || h.Reason == "ENVELOPE" {
		h.Status = "refused"
	} else if h.Reason == "ENVELOPE_BUSY" {
		h.Status = "busy"
	}
}

// logDecision writes one journal line per request: what ran, how it ended and how many
// bytes the container wrote per stream. Package and version only once the request passed
// validation (their syntax is then restricted); never the output itself.
func logDecision(h header, r request, accepted bool, out, err int64) {
	name, ver := "-", "-"
	if accepted {
		name, ver = r.Package, r.Version
	}
	reason := h.Reason
	if reason == "" {
		reason = "-"
	}
	log.Printf("decision run=%s package=%s version=%s status=%s reason=%s duration_ms=%d stdout_bytes=%d stderr_bytes=%d rejected_frame=%d",
		h.RunID, name, ver, h.Status, reason, h.Duration, max(out, h.Volume.Read[0]), max(err, h.Volume.Read[1]), h.Volume.Rejected)
}

// Publish syscall rows only. Never share Docker diagnostics or the global log tree.
var row = regexp.MustCompile("^[IWEF][0-9]{4} [0-9:.]+ +[0-9]+ strace[.]go:[0-9]+[]] ")

// Bounds of the published trace. The analyzed package controls its syscalls, so crossing a
// bound is TRACE_LIMIT (scored by the client), never a neutral failure. Measured on the VPS:
// 92 real gVisor traces, median 2.7 MB, max 12.9 MB (20% of the bound); longest line 4.4 KB.
const maxTrace = 64 << 20
const maxTraceLine = 1 << 20

// The container ID and the launcher storage path are not shared with the client. The package
// can read its own ID (cgroup paths), and node opens /sys/fs/cgroup/memory/<ID>/..., so they
// are masked in place rather than refused.
var (
	maskContainer = []byte("<container>")
	maskStorage   = []byte("<storage>")
)

func maskRow(b []byte, cid string) []byte {
	b = bytes.ReplaceAll(b, []byte(cid), maskContainer)
	b = bytes.ReplaceAll(b, []byte(cid[:12]), maskContainer)
	return bytes.ReplaceAll(b, []byte(storage), maskStorage)
}

func exportTrace(cid, run string) string {
	return publishTrace("/var/log/runsc/"+cid, traces+"/"+run, cid)
}

// publishTrace returns "" when published, TRACE_LIMIT when the package's trace crosses a
// bound, TRACE for a host-side failure.
func publishTrace(root, dir, cid string) string {
	files, e := os.ReadDir(root)
	if e != nil || len(files) > 32 {
		return "TRACE"
	}
	if os.Mkdir(dir, 0750) != nil {
		return "TRACE"
	}
	left := int64(maxTrace)
	for i, f := range files {
		if !f.Type().IsRegular() || !(strings.Contains(f.Name(), "boot") || strings.HasSuffix(f.Name(), ".log")) {
			continue
		}
		in, e := os.Open(root + "/" + f.Name())
		if e != nil {
			return "TRACE"
		}
		info, e := in.Stat()
		if e != nil {
			in.Close()
			return "TRACE"
		}
		if info.Size() > left {
			in.Close()
			return "TRACE_LIMIT"
		}
		left -= info.Size()
		reason := copyRows(in, info.Size(), fmt.Sprintf("%s/%d.log", dir, i), cid)
		in.Close()
		if reason != "" {
			return reason
		}
	}
	return ""
}

// copyRows writes the masked syscall rows of one runsc log as they are read (no whole-file
// buffer: memory stays at one line per run).
func copyRows(in io.Reader, size int64, path string, cid string) string {
	out, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0640)
	if e != nil {
		return "TRACE"
	}
	w := bufio.NewWriterSize(out, 64<<10)
	scanner := bufio.NewScanner(io.LimitReader(in, size))
	scanner.Buffer(nil, maxTraceLine)
	for scanner.Scan() {
		b := scanner.Bytes()
		if !row.Match(b) {
			continue
		}
		w.Write(maskRow(b, cid))
		w.WriteByte(10)
	}
	if errors.Is(scanner.Err(), bufio.ErrTooLong) {
		out.Close()
		return "TRACE_LIMIT"
	}
	if scanner.Err() != nil || w.Flush() != nil || out.Close() != nil {
		out.Close()
		return "TRACE"
	}
	return ""
}

func recoverSlot(path string) bool {
	return reconcile(path, dockerResult)
}
func reconcile(path string, run dockerCall) bool {
	b, e := os.ReadFile(path + "/record")
	if os.IsNotExist(e) {
		return os.RemoveAll(path) == nil
	}
	var r record
	if e != nil || json.Unmarshal(b, &r) != nil || !r.cleanup(run) {
		return false
	}
	return os.RemoveAll(path) == nil
}
func main() {
	u, e := user.Lookup("muaddib")
	if e != nil {
		log.Fatal(e)
	}
	uid, e = strconv.Atoi(u.Uid)
	if e != nil || uid <= 0 {
		log.Fatal("invalid uid")
	}
	dns = os.Getenv("UPSTREAM_DNS")
	if net.ParseIP(dns) == nil {
		log.Fatal("invalid DNS")
	}
	n, e := strconv.Atoi(os.Getenv("SLOTS"))
	if e != nil || n < 1 || n > cap(slots) {
		log.Fatal("invalid slots")
	}
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" {
		log.Fatal("socket activation required")
	}
	if e := clearTraces(traces); e != nil {
		log.Fatal("traces: ", e)
	}
	f := os.NewFile(3, "run.sock")
	listener, e := net.FileListener(f)
	if e != nil {
		log.Fatal(e)
	}
	f.Close()
	for i := 0; i < cap(slots); i++ {
		path := fmt.Sprintf("%s/slot-%d", storage, i)
		if !recoverSlot(path) {
			log.Print("slot quarantined ", i)
		} else if i < n {
			slots <- path
		}
	}
	if len(slots) == 0 {
		log.Fatal("no slots")
	}
	clients := make(chan struct{}, maxClients)
	for {
		c, e := listener.Accept()
		if e != nil {
			log.Fatal(e)
		}
		accept(c.(*net.UnixConn), clients, execute)
	}
}

// accept serves a connection while fewer than maxClients are pending or running; past that the
// client gets a busy answer (CLIENTS) instead of a silent close, and retries.
func accept(c *net.UnixConn, clients chan struct{}, run executor) {
	select {
	case clients <- struct{}{}:
		go func() { defer func() { <-clients }(); serve(c, run) }()
	default:
		go refuseClient(c)
	}
}
func refuseClient(c *net.UnixConn) {
	defer c.Close()
	h := header{V: 1, RunID: id(16), Status: "busy", Reason: "CLIENTS"}
	logDecision(h, request{}, false, 0, 0)
	b, _ := json.Marshal(h)
	c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if binary.Write(c, binary.BigEndian, uint32(len(b))) == nil {
		c.Write(b)
	}
}
