package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os/exec"
	"reflect"
	"strings"
	"testing"
)

func TestStreams(t *testing.T) {
	for _, size := range []int{1, 1 << 20, 1<<20 + 1} {
		var b bytes.Buffer
		for i, n := range []int{1, size - 1} {
			b.Write([]byte{byte(i + 1), 0, 0, 0})
			binary.Write(&b, binary.BigEndian, uint32(n))
			b.Write(bytes.Repeat([]byte{255}, n))
		}
		a, e, _, r := streams(&b)
		if size > 1<<20 {
			if r != "OUTPUT_LIMIT" || a != nil || e != nil {
				t.Fatal(r)
			}
		} else if r != "" || len(a) != 1 || len(e) != size-1 || a[0] != 255 {
			t.Fatal(r)
		}
	}
	for _, bad := range []string{"x", "\x01\x00\x00\x00\x00\x00\x00\x01", "\x03abcdefg"} {
		if _, _, _, r := streams(strings.NewReader(bad)); r != "ENGINE" {
			t.Fatal(r)
		}
	}
}

// Compare with the real JS builder when running the cross-language gate.
func TestParity(t *testing.T) {
	node, e := exec.LookPath("node")
	if e != nil {
		t.Skip("requires Node")
	}
	for _, prof := range []string{"ordinary", "escalation"} {
		for _, offset := range []int{0, 72, 168} {
			for _, path := range []string{"", "/private/target.tgz"} {
				r, _ := decode([]byte(good))
				r.Offset = offset
				r.Profile = prof
				c := canaries()
				got := profile(r, "test", "dev-laptop-abcd", "8.8.8.8", path, c)
				args := map[string]any{"containerName": "test", "fakeHostname": "dev-laptop-abcd", "gvisorMode": true, "mode": r.Mode, "timeOffset": offset * 3600000, "scannedTarball": path, "upstreamDns": "8.8.8.8", "packageName": r.Package, "version": r.Version, "canaryTokens": c, "profile": prof}
				data, _ := json.Marshal(args)
				b, e := exec.Command(node, "-e", `const a=JSON.parse(process.argv[1]);a.canaryTokens=Object.fromEntries(Object.keys(require('../src/integrations/canary-tokens').generateCanaryTokens().tokens).map(k=>[k,a.canaryTokens[k]]));process.stdout.write(JSON.stringify(require('../src/sandbox').buildDockerArgs(a)))`, string(data)).Output()
				if e != nil {
					t.Fatal(e)
				}
				var want []string
				if json.Unmarshal(b, &want) != nil {
					t.Fatal("reference")
				}
				for i, v := range want {
					if strings.HasPrefix(v, "CANARY_SSH_KEY=") && len(v) == len(got[i]) && strings.HasPrefix(got[i], "CANARY_SSH_KEY=") {
						want[i] = got[i]
					}
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("profile mismatch %q %q", got, want)
				}
			}
		}
	}
}
