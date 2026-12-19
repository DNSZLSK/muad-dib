package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const socket = "/run/docker.sock"
const maxOutput = 1 << 20

var dockerID = regexp.MustCompile("^[a-f0-9]{64}$")

// volume counts what the container wrote, for the journal: bytes accepted per stream
// (stdout, stderr) and the size of the frame that crossed the limit, if any. Never content.
type volume struct {
	Read     [2]int64
	Rejected int64
}

func streams(rd io.Reader) ([]byte, []byte, volume, string) {
	var output [2]bytes.Buffer
	var v volume
	left := maxOutput
	for {
		var h [8]byte
		_, err := io.ReadFull(rd, h[:])
		if err == io.EOF {
			return output[0].Bytes(), output[1].Bytes(), v, ""
		}
		if err != nil || h[0] < 1 || h[0] > 2 || h[1]|h[2]|h[3] != 0 {
			return nil, nil, v, "ENGINE"
		}
		n := int(binary.BigEndian.Uint32(h[4:]))
		if n > left {
			v.Rejected = int64(n)
			return nil, nil, v, "OUTPUT_LIMIT"
		}
		if _, err = io.CopyN(&output[h[0]-1], rd, int64(n)); err != nil {
			return nil, nil, v, "ENGINE"
		}
		v.Read[h[0]-1] += int64(n)
		left -= n
	}
}
func command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "/usr/bin/docker", args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=/nonexistent", "DOCKER_HOST=unix://" + socket}
	cmd.WaitDelay = time.Second
	return cmd
}
func docker(ctx context.Context, args ...string) string {
	result, _ := dockerResult(ctx, args...)
	return result
}

type dockerCall func(context.Context, ...string) (string, error)

func dockerResult(ctx context.Context, args ...string) (string, error) {
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	b, err := command(c, args...).Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// Only the daemon's framed attach stream can reach the client. CLI diagnostics
// (including warnings during a successful start) stay on the host.
func collect(ctx context.Context, cid string, v *volume) ([]byte, []byte, int, string) {
	return capture(ctx, cid, socket, command(ctx, "start", "-a", cid), v)
}

func capture(ctx context.Context, cid, endpoint string, cmd *exec.Cmd, v *volume) ([]byte, []byte, int, string) {
	c, e := (&net.Dialer{}).DialContext(ctx, "unix", endpoint)
	if e != nil {
		return nil, nil, -1, "ENGINE"
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(c, "POST /v1.45/containers/%s/attach?stream=1&stdout=1&stderr=1 HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Length: 0\r\n\r\n", cid)
	b := bufio.NewReader(c)
	res, e := http.ReadResponse(b, nil)
	if e != nil || res.StatusCode != 101 {
		return nil, nil, -1, "ENGINE"
	}
	c.SetDeadline(time.Time{})
	// Register before start. With --rm a later inspect may miss the exit.
	// A CLI failure alone cannot attest a nonzero container exit.
	waitCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	tr := http.Transport{DisableKeepAlives: true, ResponseHeaderTimeout: 10 * time.Second,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", endpoint)
		}}
	req, e := http.NewRequestWithContext(waitCtx, "POST", "http://localhost/v1.45/containers/"+cid+"/wait?condition=next-exit", nil)
	if e != nil {
		return nil, nil, -1, "ENGINE"
	}
	wait, e := tr.RoundTrip(req)
	if e != nil {
		return nil, nil, -1, "ENGINE"
	}
	defer wait.Body.Close()
	if wait.StatusCode != http.StatusOK {
		return nil, nil, -1, "ENGINE"
	}
	if cmd.Start() != nil {
		return nil, nil, -1, "ENGINE"
	}
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
	}()
	out, err, read, reason := streams(b)
	*v = read
	if reason != "" {
		cmd.Process.Kill()
	}
	e = <-done
	if reason != "" {
		return nil, nil, -1, reason
	}
	if e != nil && (cmd.ProcessState == nil || !cmd.ProcessState.Exited()) {
		return nil, nil, -1, "ENGINE"
	}
	timer := time.AfterFunc(2*time.Second, cancel)
	defer timer.Stop()
	var result struct {
		StatusCode *int
		Error      any
	}
	body, e := io.ReadAll(io.LimitReader(wait.Body, 4097))
	if e != nil || len(body) > 4096 || json.Unmarshal(body, &result) != nil || result.Error != nil || result.StatusCode == nil {
		return nil, nil, -1, "ENGINE"
	}
	code := *result.StatusCode
	if code < 0 || code > 255 || code != cmd.ProcessState.ExitCode() {
		return nil, nil, -1, "ENGINE"
	}
	return out, err, code, ""
}

type record struct{ Name, ID, Image, Created string }

func (r record) identity(ctx context.Context, run dockerCall) string {
	value, err := run(ctx, "inspect", "--type=container", "--format={{.Id}} {{.Image}} {{.Created}}", r.Name)
	if err != nil {
		return ""
	}
	return value
}

var containerName = regexp.MustCompile("^npm-audit-[0-9]{13}-[a-f0-9]{8}$")

func (r record) cleanup(run dockerCall) bool {
	if !containerName.MatchString(r.Name) || !dockerID.MatchString(r.ID) || !strings.HasPrefix(r.Image, "sha256:") || !dockerID.MatchString(r.Image[7:]) || r.Created == "" {
		return false
	}
	c := context.Background()
	if r.identity(c, run) == r.ID+" "+r.Image+" "+r.Created {
		run(c, "rm", "-f", r.ID)
	}
	// A failed list cannot establish absence.
	out, e := run(c, "ps", "-aq", "--no-trunc", "--filter", "id="+r.ID)
	return e == nil && out == ""
}
func persist(path string, v any) bool {
	b, _ := json.Marshal(v)
	f, e := os.OpenFile(path+".tmp", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if e != nil {
		return false
	}
	_, e = f.Write(b)
	syncErr := f.Sync()
	closeErr := f.Close()
	if e != nil || syncErr != nil || closeErr != nil || os.Rename(path+".tmp", path) != nil {
		return false
	}
	d, e := os.Open(filepath.Dir(path))
	if e != nil {
		return false
	}
	defer d.Close()
	return d.Sync() == nil
}
func execute(ctx context.Context, r request, tokens map[string]string, dir string, reply *header) (out, err []byte, reason string) {
	if !envelopeLimit(readEnvelope) {
		return nil, nil, "ENVELOPE"
	}
	if r.Profile == "escalation" {
		admitted, readable := escalationAdmitted(readEnvelope)
		if !readable {
			return nil, nil, "ENVELOPE"
		}
		if !admitted {
			return nil, nil, "ENVELOPE_BUSY"
		}
	}
	path := ""
	if r.Tarball != nil {
		path = dir + "/target.tgz"
		if copySource(inbox, *r.Tarball, path, uid) != nil {
			return nil, nil, "SOURCE"
		}
	}
	lock, e := os.Open("/etc/muaddib-launcher/lock")
	if e != nil {
		return nil, nil, "IMAGE"
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_SH|syscall.LOCK_NB) != nil {
		return nil, nil, "IMAGE"
	}
	raw, e := os.ReadFile("/etc/muaddib-launcher/image")
	pin := strings.TrimSpace(string(raw))
	if e != nil || !strings.HasPrefix(pin, "sha256:") || !dockerID.MatchString(pin[7:]) || docker(ctx, "image", "inspect", "--format={{.Id}}", image) != pin {
		return nil, nil, "IMAGE"
	}
	if docker(ctx, "info", "--format={{range $k,$v := .Runtimes}}{{if eq $k \"runsc\"}}runsc{{end}}{{end}}") != "runsc" {
		return nil, nil, "RUNTIME"
	}
	rec := record{Name: fmt.Sprintf("npm-audit-%d-%s", time.Now().UnixMilli(), id(4)), Image: pin}
	args := profile(r, rec.Name, "dev-laptop-"+id(2), dns, path, tokens)
	// Separate create and start so identity is durably registered before execution.
	args[0] = "create"
	journal := dir + "/record"
	if !persist(journal, rec) {
		return nil, nil, "ENGINE"
	}
	rec.ID = docker(ctx, args...)
	if !dockerID.MatchString(rec.ID) {
		return nil, nil, "CLEANUP"
	}
	fields := strings.Fields(rec.identity(ctx, dockerResult))
	if len(fields) != 3 || fields[0] != rec.ID || fields[1] != pin {
		return nil, nil, "CLEANUP"
	}
	rec.Created = fields[2]
	if !persist(journal, rec) {
		return nil, nil, "CLEANUP"
	}
	defer func() {
		if !rec.cleanup(dockerResult) {
			out = nil
			err = nil
			reason = "CLEANUP"
		}
	}()
	out, err, exit, reason := collect(ctx, rec.ID, &reply.Volume)
	if reason == "" {
		reply.ExitCode = &exit
		if r := exportTrace(rec.ID, reply.RunID); r != "" {
			return nil, nil, r
		}
	}
	return out, err, reason
}
