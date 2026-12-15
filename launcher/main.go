package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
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

const traces = "/run/muaddib-launcher/traces"

var dns string
var uid int
var active sessions
var slots = make(chan string, 7)

type header struct {
	V        int               `json:"v"`
	RunID    string            `json:"runId"`
	Session  string            `json:"session"`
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

type executor func(context.Context, request, *session, string, *header) ([]byte, []byte, string)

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
	defer func() {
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
	}()
	if peer(c) != uid {
		return
	}
	c.SetReadDeadline(start.Add(2 * time.Second))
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
	defer func() {
		if h.Reason == "CLEANUP" || os.RemoveAll(slot) != nil {
			log.Print("slot quarantined ", filepath.Base(slot))
			return
		}
		slots <- slot
	}()
	a := active.issue(r, uid, time.Now())
	if a == nil {
		h.Reason = "SESSION"
		return
	}
	h.Session = a.Token
	if os.Mkdir(slot, 0700) != nil {
		h.Reason = "CLEANUP"
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), min(limit, time.Duration(r.Timeout)*time.Millisecond))
	defer cancel()
	go watch(c, ctx, cancel)
	out, err, h.Reason = run(ctx, r, a, slot, &h)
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
		h.Tokens = a.tokens
	} else if h.Reason == "SOURCE" || h.Reason == "IMAGE" || h.Reason == "RUNTIME" {
		h.Status = "refused"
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

var traceBudget = make(chan struct{}, 32)

func exportTrace(cid, run string) bool {
	return publishTrace("/var/log/runsc/"+cid, traces+"/"+run, cid)
}
func publishTrace(root, dir, cid string) bool {
	files, e := os.ReadDir(root)
	if e != nil || len(files) > 32 {
		return false
	}
	select {
	case traceBudget <- struct{}{}:
	default:
		return false
	}
	if os.Mkdir(dir, 0750) != nil {
		<-traceBudget
		return false
	}
	time.AfterFunc(60*time.Second, func() { os.RemoveAll(dir); <-traceBudget })
	left := int64(32 << 20)
	for i, f := range files {
		if !f.Type().IsRegular() || !(strings.Contains(f.Name(), "boot") || strings.HasSuffix(f.Name(), ".log")) {
			continue
		}
		in, e := os.Open(root + "/" + f.Name())
		if e != nil {
			return false
		}
		info, e := in.Stat()
		if e != nil || info.Size() > left {
			in.Close()
			return false
		}
		left -= info.Size()
		scanner := bufio.NewScanner(io.LimitReader(in, info.Size()))
		scanner.Buffer(nil, 1<<20)
		var buf bytes.Buffer
		for scanner.Scan() {
			b := scanner.Bytes()
			if !row.Match(b) {
				continue
			}
			if bytes.Contains(b, []byte(cid[:12])) || bytes.Contains(b, []byte(storage)) {
				in.Close()
				return false
			}
			buf.Write(b)
			buf.WriteByte(10)
		}
		in.Close()
		if scanner.Err() != nil || os.WriteFile(fmt.Sprintf("%s/%d.log", dir, i), buf.Bytes(), 0640) != nil {
			return false
		}
	}
	return true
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
	clients := make(chan struct{}, 16)
	for {
		c, e := listener.Accept()
		if e != nil {
			log.Fatal(e)
		}
		select {
		case clients <- struct{}{}:
			go func() { defer func() { <-clients }(); serve(c.(*net.UnixConn), execute) }()
		default:
			c.Close()
		}
	}
}
