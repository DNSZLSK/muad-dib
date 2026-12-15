package main

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"time"
)

const good = `{"v":1,"op":"RunSandbox","package":"@scope/a","version":"1.0.0-beta.3","mode":"permissive","timeoutMs":90000,"offsetHours":0,"session":null,"tarballPath":null}`

func TestRequest(t *testing.T) {
	if _, e := decode([]byte(good)); e != "" {
		t.Fatal(e)
	}
	for _, pair := range [][2]string{{"@scope/a", "../a"}, {"@scope/a", "-x"}, {"1.0.0-beta.3", "latest"}, {"1.0.0-beta.3", "1.0.0-01"}, {"90000", "0"}, {"90000", "90000.0"}, {"permissive", "strict"}, {"package", "Package"}, {"tarballPath", "image"}, {`"session":null,`, ""}, {`"tarballPath":null`, `"tarballPath":"/etc/passwd"`}, {"}", `,"v":1}`}, {"}", `,"privileged":true}`}, {"}", `,"network":"host"}`}, {"}", `,"canary":false}`}, {"}", `,"runtime":"runc"}`}, {"}", `,"mounts":[]}`}, {"}", `,"capAdd":[]}`}, {"0,\"session", "1,\"session"}, {"RunSandbox", "inspect"}, {"RunSandbox", "\xff"}} {
		if _, e := decode([]byte(strings.Replace(good, pair[0], pair[1], 1))); e == "" {
			t.Error(pair)
		}
	}
}
func TestFrame(t *testing.T) {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, uint32(len(good)))
	b = append(b, good...)
	if _, e := frame(bytes.NewReader(b)); e != "" {
		t.Fatal(e)
	}
	for _, bad := range [][]byte{b[:2], b[:10], append(b, b...), {0, 0, 16, 1}} {
		if _, e := frame(bytes.NewReader(bad)); e != "FRAME" {
			t.Fatal(e)
		}
	}
}
func TestSession(t *testing.T) {
	r, _ := decode([]byte(good))
	s := sessions{}
	a := s.issue(r, 1, time.Now())
	if a == nil {
		t.Fatal()
	}
	r.Offset = 72
	r.Session = &a.Token
	bad := r
	bad.Version = "1.0.1"
	if s.issue(bad, 1, time.Now()) != nil || s.issue(r, 2, time.Now()) != nil || s.issue(r, 1, time.Now()) != a || s.issue(r, 1, time.Now()) != nil {
		t.Fatal()
	}
	r.Offset = 168
	if s.issue(r, 1, time.Now().Add(time.Hour)) != nil {
		t.Fatal()
	}
}
