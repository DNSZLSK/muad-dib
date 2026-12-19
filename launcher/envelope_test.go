package main

import (
	"context"
	"errors"
	"testing"
)

// Every container is created in the sandbox slice, right after the runtime (same position as
// buildDockerArgs, checked by TestParity).
func TestProfileEnvelope(t *testing.T) {
	r, _ := decode([]byte(good))
	a := profile(r, "test", "dev-laptop-abcd", "8.8.8.8", "", canaries())
	for i, v := range a {
		if v == "--runtime=runsc" {
			if i+1 < len(a) && a[i+1] == "--cgroup-parent="+envelope {
				return
			}
			t.Fatalf("cgroup parent not right after the runtime: %q", a)
		}
	}
	t.Fatalf("no runtime: %q", a)
}

// A run starts only when the slice has a numeric memory limit: without the slice unit, Docker
// would create the slice on the fly, without any limit.
func TestEnvelopeLimit(t *testing.T) {
	read := func(b string, e error) func(string) ([]byte, error) {
		return func(p string) ([]byte, error) {
			if p != envelopeMax {
				t.Fatalf("read %s", p)
			}
			return []byte(b), e
		}
	}
	if !envelopeLimit(read("1992294400\n", nil)) {
		t.Fatal("numeric limit refused")
	}
	for _, c := range []struct {
		b string
		e error
	}{{"max\n", nil}, {"", nil}, {"0\n", nil}, {"-1\n", nil}, {"12x\n", nil}, {"1992294400\n", errors.New("missing")}} {
		if envelopeLimit(read(c.b, c.e)) {
			t.Fatalf("accepted %q %v", c.b, c.e)
		}
	}
}

// execute checks the slice before anything else: no numeric limit, no run.
func TestExecuteEnvelope(t *testing.T) {
	old := readEnvelope
	defer func() { readEnvelope = old }()
	r, _ := decode([]byte(good))
	for limit, want := range map[string]string{"max\n": "ENVELOPE", "1992294400\n": "IMAGE"} {
		readEnvelope = func(string) ([]byte, error) { return []byte(limit), nil }
		// With a numeric limit the run goes on, up to the image check (no lock file here).
		if _, _, reason := execute(context.Background(), r, nil, t.TempDir(), &header{}); reason != want {
			t.Fatalf("limit %q: %s", limit, reason)
		}
	}
}

// A run refused for the slice is a refusal (the client reports it inconclusive).
func TestEnvelopeRefused(t *testing.T) {
	slots <- t.TempDir() + "/slot"
	defer func() {
		if len(slots) > 0 {
			<-slots
		}
	}()
	refuse := func(ctx context.Context, r request, tokens map[string]string, path string, h *header) ([]byte, []byte, string) {
		return nil, nil, "ENVELOPE"
	}
	if h := call(t, client(t, refuse), good); h.Status != "refused" || h.Reason != "ENVELOPE" {
		t.Fatal(h)
	}
}
