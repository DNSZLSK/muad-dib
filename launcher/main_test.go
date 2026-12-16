package main

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

const good = `{"v":1,"op":"RunSandbox","package":"@scope/a","version":"1.0.0-beta.3","mode":"permissive","timeoutMs":90000,"offsetHours":0,"tarballPath":null}`

func TestRequest(t *testing.T) {
	if _, e := decode([]byte(good)); e != "" {
		t.Fatal(e)
	}
	for _, pair := range [][2]string{{"@scope/a", "../a"}, {"@scope/a", "-x"}, {"1.0.0-beta.3", "latest"}, {"1.0.0-beta.3", "1.0.0-01"}, {"90000", "0"}, {"90000", "90000.0"}, {"permissive", "strict"}, {"package", "Package"}, {"tarballPath", "image"}, {`"offsetHours":0,`, ""}, {"}", `,"session":null}`}, {"}", `,"tokens":{"NPM_TOKEN":"x"}}`}, {`"tarballPath":null`, `"tarballPath":"/etc/passwd"`}, {"}", `,"v":1}`}, {"}", `,"privileged":true}`}, {"}", `,"network":"host"}`}, {"}", `,"canary":false}`}, {"}", `,"runtime":"runc"}`}, {"}", `,"mounts":[]}`}, {"}", `,"capAdd":[]}`}, {"RunSandbox", "inspect"}, {"RunSandbox", "\xff"}} {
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

// Every offset of the plan is accepted on its own, and nothing else.
func TestOffsets(t *testing.T) {
	at := func(v string) string {
		_, e := decode([]byte(strings.Replace(good, `"offsetHours":0`, `"offsetHours":`+v, 1)))
		return e
	}
	for _, v := range []string{"0", "72", "168"} {
		if e := at(v); e != "" {
			t.Error(v, e)
		}
	}
	for _, v := range []string{"1", "-72", "71", "73", "167", "169", "720", "72.5", `"72"`, "null", "1e99"} {
		if at(v) == "" {
			t.Error(v)
		}
	}
}
