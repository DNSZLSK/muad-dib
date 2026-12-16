package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSourceRace(t *testing.T) {
	dir := t.TempDir()
	name := fmt.Sprintf("%x.tgz", sha256.Sum256([]byte("ok")))
	p := filepath.Join(dir, name)
	if e := os.WriteFile(p, []byte("ok"), 0600); e != nil {
		t.Fatal(e)
	}
	dest := t.TempDir() + "/copy"
	for _, changed := range []int{2, 3} {
		calls := 0
		mount := func(int) string {
			calls++
			if calls == changed {
				return "foreign"
			}
			return "data"
		}
		if e := copyChecked(dir, name, dest, os.Getuid(), mount, io.Copy); e == nil {
			t.Fatal("mount", changed)
		}
	}
	mutate := func(w io.Writer, r io.Reader) (int64, error) {
		n, e := io.Copy(w, r)
		time.Sleep(15 * time.Millisecond)
		if os.WriteFile(p, []byte("no"), 0600) != nil {
			t.Fatal("change")
		}
		return n, e
	}
	if e := copyChecked(dir, name, dest, os.Getuid(), mountID, mutate); e == nil {
		t.Fatal("changed source")
	}
	if _, e := os.Stat(dest); !os.IsNotExist(e) {
		t.Fatal("partial copy")
	}
}
func TestCrashRecovery(t *testing.T) {
	if dir := os.Getenv("TEST_LAUNCHER_CRASH_DIR"); dir != "" {
		r := record{Name: "npm-audit-1234567890123-1234abcd", ID: id(32), Image: "sha256:" + id(32), Created: time.Now().UTC().Format(time.RFC3339Nano)}
		if !persist(dir+"/record", r) {
			t.Fatal("save")
		}
		// Interrupt between writing the next temporary file and atomic rename.
		if os.WriteFile(dir+"/record.tmp", []byte("{"), 0600) != nil {
			t.Fatal("tmp")
		}
		os.Exit(23)
	}
	dir := t.TempDir() + "/slot"
	if os.Mkdir(dir, 0700) != nil {
		t.Fatal("slot")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestCrashRecovery$")
	cmd.Env = append(os.Environ(), "TEST_LAUNCHER_CRASH_DIR="+dir)
	if cmd.Run() == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 23 {
		t.Fatal("crash fixture")
	}
	var r record
	b, e := os.ReadFile(dir + "/record")
	if e != nil || json.Unmarshal(b, &r) != nil {
		t.Fatal("no durable record")
	}
	var calls []string
	reap := func(ctx context.Context, args ...string) (string, error) {
		calls = append(calls, args[0])
		switch args[0] {
		case "inspect":
			return r.ID + " " + r.Image + " " + r.Created, nil
		case "rm":
			if args[2] != r.ID {
				t.Fatal("different id")
			}
		case "ps":
			return "", nil
		}
		return "", nil
	}
	if !reconcile(dir, reap) || !reconcile(dir, reap) || strings.Join(calls, ",") != "inspect,rm,ps" {
		t.Fatal(calls)
	}
}
func TestDeadline(t *testing.T) {
	uid = os.Getuid()
	slots <- t.TempDir() + "/slot"
	defer func() { <-slots }()
	c := clientWithLimit(t, func(ctx context.Context, r request, tokens map[string]string, path string, h *header) ([]byte, []byte, string) {
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
		return []byte("partial"), []byte("diagnostic"), ""
	}, 40*time.Millisecond)
	h := call(t, c, good)
	if h.Status != "timeout" || h.Reason != "DEADLINE" || h.Duration > 800 || h.Stdout+h.Stderr != 0 || h.ExitCode != nil {
		t.Fatal(h)
	}
}
func TestRecovery(t *testing.T) {
	rec := record{Name: "npm-audit-1234567890123-1234abcd", ID: id(32), Created: time.Now().UTC().Format(time.RFC3339Nano), Image: "sha256:" + id(32)}
	for _, scenario := range []string{"owned", "absent", "wrong-image", "wrong-id", "wrong-date", "no-id", "bad-record", "unconfirmed", "offline"} {
		t.Run(scenario, func(t *testing.T) {
			path := t.TempDir() + "/slot"
			os.Mkdir(path, 0700)
			r := rec
			if scenario == "no-id" {
				r.ID = ""
			}
			if !persist(path+"/record", r) {
				t.Fatal()
			}
			if scenario == "bad-record" {
				os.WriteFile(path+"/record", []byte("{"), 0600)
			}
			removed := false
			run := func(ctx context.Context, args ...string) (string, error) {
				if scenario == "offline" {
					return "", io.ErrClosedPipe
				}
				switch args[0] {
				case "inspect":
					if scenario == "absent" {
						return "", io.EOF
					}
					a := []string{rec.ID, rec.Image, rec.Created}
					switch scenario {
					case "wrong-image":
						a[1] = "sha256:" + id(32)
					case "wrong-id":
						a[0] = id(32)
					case "wrong-date":
						a[2] = "different"
					}
					return strings.Join(a, " "), nil
				case "rm":
					if !slices.Equal(args, []string{"rm", "-f", rec.ID}) {
						t.Fatal(args)
					}
					removed = true
					return rec.ID, nil
				case "ps":
					if scenario == "absent" || removed && scenario != "unconfirmed" {
						return "", nil
					}
					return rec.ID, nil
				}
				t.Fatal(args)
				return "", io.EOF
			}
			ok := reconcile(path, run)
			if removed != (scenario == "owned" || scenario == "unconfirmed") {
				t.Fatal("wrong cleanup", scenario)
			}
			if ok != (scenario == "owned" || scenario == "absent") {
				t.Fatal("unexpected reuse", scenario)
			}
			if _, e := os.Stat(path + "/record"); os.IsNotExist(e) != ok {
				t.Fatal("record")
			}
		})
	}
}
func TestEngine(t *testing.T) {
	for _, test := range []string{"0", "1", "42", "125", "126", "127", "137", "255", "daemon", "truncated", "bad-wait", "wrong-exit", "missing-cli", "wait-error", "bad-code"} {
		t.Run(test, func(t *testing.T) {
			cid := id(32)
			path := t.TempDir() + "/engine"
			l, e := net.Listen("unix", path)
			if e != nil {
				t.Fatal(e)
			}
			defer l.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			code, invalid := strconv.Atoi(test)
			if invalid != nil {
				code = 1
			}
			go func() {
				for {
					c, e := l.Accept()
					if e != nil {
						return
					}
					go func() {
						defer c.Close()
						req, e := http.ReadRequest(bufio.NewReader(c))
						if e != nil {
							return
						}
						if test == "daemon" {
							io.WriteString(c, "HTTP/1.1 500 Error\r\nContent-Length: 6\r\n\r\nsecret")
							return
						}
						switch req.URL.RequestURI() {
						case "/v1.45/containers/" + cid + "/wait?condition=next-exit":
							b := fmt.Sprintf("{\"StatusCode\":%d}", code)
							switch test {
							case "bad-wait":
								b = "{}"
							case "wrong-exit":
								b = "{\"StatusCode\":42}"
							case "wait-error":
								b = "{\"StatusCode\":1,\"Error\":{\"Message\":\"secret\"}}"
							case "bad-code":
								b = "{\"StatusCode\":999}"
							}
							fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(b), b)
						case "/v1.45/containers/" + cid + "/attach?stream=1&stdout=1&stderr=1":
							io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n\x01\x00\x00\x00\x00\x00\x00\x03out\x02\x00\x00\x00\x00\x00\x00\x03err")
							if test == "truncated" {
								io.WriteString(c, "\x01")
							}
						}
					}()
				}
			}()
			cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "exit "+strconv.Itoa(code))
			if test == "missing-cli" {
				cmd = exec.CommandContext(ctx, "/nonexistent")
			}
			var v volume
			out, err, status, reason := capture(ctx, cid, path, cmd, &v)
			if invalid == nil {
				if reason != "" || status != code || string(out) != "out" || string(err) != "err" {
					t.Fatal(status, reason)
				}
			} else if reason != "ENGINE" || status != -1 || len(out)+len(err) > 0 {
				t.Fatal("diagnostics", status, reason)
			}
		})
	}
}
