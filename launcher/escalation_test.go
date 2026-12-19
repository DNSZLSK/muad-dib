package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// The request frame may arrive late (a busy client): 30 s, not 2 s.
func TestFrameWaitIs30s(t *testing.T) {
	if frameWait != 30*time.Second {
		t.Fatal(frameWait)
	}
}

// Same proportions as 25 s accepted and 35 s refused under 30 s, scaled down for the suite.
func TestFrameWaitBoundary(t *testing.T) {
	old, oldUID := frameWait, uid
	defer func() { frameWait, uid = old, oldUID }()
	frameWait = 300 * time.Millisecond
	uid = os.Getuid()
	for _, c := range []struct {
		delay time.Duration
		want  string
	}{{250 * time.Millisecond, ""}, {350 * time.Millisecond, "FRAME"}} {
		slot := t.TempDir() + "/slot"
		slots <- slot
		conn := client(t, fake)
		time.Sleep(c.delay)
		binary.Write(conn, binary.BigEndian, uint32(len(good)))
		io.WriteString(conn, good)
		conn.CloseWrite()
		h := call(t, conn, "")
		io.Copy(io.Discard, conn)
		conn.Close()
		if c.want == "" && (h.Status != "completed" || h.Reason != "") || c.want != "" && h.Reason != c.want {
			t.Fatalf("after %v: %s %s", c.delay, h.Status, h.Reason)
		}
		select {
		case <-slots:
		case <-time.After(5 * time.Second):
			if c.want == "" {
				t.Fatal("slot not returned")
			}
		}
	}
}

// Past the bound on pending connections, the client gets a distinct refusal, not a silent close.
func TestClientsBound(t *testing.T) {
	l, e := net.ListenUnix("unix", &net.UnixAddr{Name: t.TempDir() + "/s", Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	conn, e := net.DialUnix("unix", nil, l.Addr().(*net.UnixAddr))
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	s, e := l.AcceptUnix()
	if e != nil {
		t.Fatal(e)
	}
	full := make(chan struct{}, 1)
	full <- struct{}{}
	accept(s, full, fake)
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if h := call(t, conn, ""); h.Status != "busy" || h.Reason != "CLIENTS" {
		t.Fatal(h)
	}
	if len(full) != 1 {
		t.Fatal("refusal took a client place")
	}
}

// profile: absent means ordinary; only ordinary and escalation are accepted. The request never
// carries numeric limits (an unknown key is a schema error).
func TestProfileField(t *testing.T) {
	base := strings.TrimSuffix(good, "}")
	if r, reason := decode([]byte(good)); reason != "" || r.Profile != "ordinary" {
		t.Fatal("absent:", r.Profile, reason)
	}
	for v, want := range map[string]string{`"ordinary"`: "", `"escalation"`: "", `""`: "POLICY", `"Escalation"`: "POLICY", `"big"`: "POLICY", `1`: "SCHEMA", `null`: "SCHEMA", `{"memory":1024}`: "SCHEMA"} {
		r, reason := decode([]byte(base + `,"profile":` + v + `}`))
		if reason != want || want == "" && r.Profile != strings.Trim(v, `"`) {
			t.Fatalf("profile %s: %q %q", v, r.Profile, reason)
		}
	}
	for _, k := range []string{`"memory":"1024m"`, `"installSize":"768m"`, `"oomScoreAdj":1000`} {
		if _, reason := decode([]byte(base + "," + k + "}")); reason != "SCHEMA" {
			t.Fatalf("%s: %s", k, reason)
		}
	}
}

func argsOf(t *testing.T, profileName string) []string {
	r, _ := decode([]byte(good))
	r.Profile = profileName
	return profile(r, "test", "dev-laptop-abcd", "8.8.8.8", "", canaries())
}

// The escalation profile: 1024m, 768m for the install, and the first victim of the slice.
func TestEscalationArgs(t *testing.T) {
	a, o := strings.Join(argsOf(t, "escalation"), " "), strings.Join(argsOf(t, "ordinary"), " ")
	for _, want := range []string{"--memory=1024m", "/sandbox/install:rw,exec,nosuid,size=768m", "-e MUADDIB_GVISOR=1 --oom-score-adj=1000"} {
		if !strings.Contains(a, want) {
			t.Fatalf("escalation lacks %q: %s", want, a)
		}
	}
	for _, want := range []string{"--memory=512m", "/sandbox/install:rw,exec,nosuid,size=256m"} {
		if !strings.Contains(o, want) {
			t.Fatalf("ordinary lacks %q: %s", want, o)
		}
	}
	if strings.Contains(o, "oom-score-adj") || strings.Contains(o, "1024m") {
		t.Fatalf("ordinary changed: %s", o)
	}
}

// Admission: an escalation run starts only while the slice uses at most 620 MiB. An ordinary
// run is not subject to it. An unreadable slice refuses the escalation run.
func TestEscalationAdmission(t *testing.T) {
	old := readEnvelope
	defer func() { readEnvelope = old }()
	r, _ := decode([]byte(good))
	bad := "not-a-source"
	r.Tarball = &bad
	for _, c := range []struct {
		prof, current string
		err           error
		want          string
	}{
		{"escalation", "734003200\n", nil, "ENVELOPE_BUSY"}, // 700 MiB
		{"escalation", "650117121\n", nil, "ENVELOPE_BUSY"}, // 620 MiB + 1
		{"escalation", "650117120\n", nil, "SOURCE"},        // 620 MiB
		{"escalation", "524288000\n", nil, "SOURCE"},        // 500 MiB
		{"escalation", "", errors.New("missing"), "ENVELOPE"},
		{"escalation", "x\n", nil, "ENVELOPE"},
		{"ordinary", "1610612736\n", nil, "SOURCE"}, // 1.5 GiB: not subject to admission
	} {
		readEnvelope = func(p string) ([]byte, error) {
			if p == envelopeMax {
				return []byte("1992294400\n"), nil
			}
			if p != envelopeCurrent {
				t.Fatalf("read %s", p)
			}
			return []byte(c.current), c.err
		}
		r.Profile = c.prof
		if _, _, reason := execute(context.Background(), r, nil, t.TempDir(), &header{}); reason != c.want {
			t.Fatalf("%s %q: %s", c.prof, c.current, reason)
		}
	}
}

// An admission refusal is a busy answer: the client retries, then queues the package again.
func TestEnvelopeBusyStatus(t *testing.T) {
	old := uid
	defer func() { uid = old }()
	uid = os.Getuid()
	slot := t.TempDir() + "/slot"
	slots <- slot
	busy := func(ctx context.Context, r request, tokens map[string]string, path string, h *header) ([]byte, []byte, string) {
		return nil, nil, "ENVELOPE_BUSY"
	}
	c := client(t, busy)
	h := call(t, c, good)
	io.Copy(io.Discard, c)
	c.Close()
	select {
	case <-slots:
	case <-time.After(5 * time.Second):
		t.Fatal("slot not returned")
	}
	if h.Status != "busy" || h.Reason != "ENVELOPE_BUSY" {
		t.Fatal(h)
	}
}
