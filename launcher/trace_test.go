package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Replay the committed runsc fixtures through the production parser on both sides.
func TestTraceParity(t *testing.T) {
	files, e := filepath.Glob("../tests/samples/gvisor/runsc-*.log*")
	if e != nil || len(files) < 5 {
		t.Fatal("missing fixtures")
	}
	for _, p := range files {
		t.Run(filepath.Base(p), func(t *testing.T) {
			b, e := os.ReadFile(p)
			if e != nil {
				t.Fatal(e)
			}
			if strings.HasSuffix(p, ".gz") {
				z, e := gzip.NewReader(bytes.NewReader(b))
				if e != nil {
					t.Fatal(e)
				}
				b, e = io.ReadAll(z)
				z.Close()
				if e != nil {
					t.Fatal(e)
				}
			}
			src := t.TempDir()
			dst := t.TempDir() + "/trace"
			if os.WriteFile(src+"/boot.log", b, 0600) != nil || publishTrace(src, dst, id(32)) != "" {
				t.Fatal("projection")
			}
			got, e := os.ReadFile(dst + "/0.log")
			if e != nil || len(got) == 0 {
				t.Fatal("empty trace")
			}
			data, _ := json.Marshal([]string{string(b), string(got)})
			cmd := exec.Command("node", "-e", `const parse=require('../src/sandbox/gvisor-parser').parseGvisorStrace;
 const [original,projected]=JSON.parse(require('fs').readFileSync(0,'utf8'));
 require('assert/strict').deepEqual(parse(projected),parse(original))`)
			cmd.Stdin = bytes.NewReader(data)
			if out, e := cmd.CombinedOutput(); e != nil {
				t.Fatalf("%v %.300s", e, out)
			}
		})
	}
}
