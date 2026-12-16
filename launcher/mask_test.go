package main

import (
	"os"
	"strings"
	"testing"
)

const traceRow = "I1216 00:34:33.105211       1 strace.go:614] [  20:  20] "

func publishOne(t *testing.T, content string, cid string) (string, string) {
	t.Helper()
	src := t.TempDir()
	dst := t.TempDir() + "/trace"
	if e := os.WriteFile(src+"/runsc.log.20261216-003432.693839.boot.txt", []byte(content), 0600); e != nil {
		t.Fatal(e)
	}
	reason := publishTrace(src, dst, cid)
	got, _ := os.ReadFile(dst + "/0.log")
	return reason, string(got)
}

// Node reads its memory limit under the container cgroup, whose path is the full container ID.
func TestTraceMasksCgroupLine(t *testing.T) {
	cid := id(32)
	line := traceRow + "MainThread E open(0x7eb3dbd12f30 /sys/fs/cgroup/memory/" + cid + "/memory.soft_limit_in_bytes, O_RDONLY|O_CLOEXEC, 0o0)"
	reason, got := publishOne(t, line+"\n", cid)
	if reason != "" {
		t.Fatalf("refused: %s", reason)
	}
	if strings.Contains(got, cid[:12]) || !strings.Contains(got, "/sys/fs/cgroup/memory/<container>/memory.soft_limit_in_bytes") {
		t.Fatalf("not masked: %s", got)
	}
}

// The short ID alone, and the launcher storage path, are masked wherever they appear.
func TestTraceMasksShortIDAndStorage(t *testing.T) {
	cid := id(32)
	rows := []string{
		traceRow + "sh E openat(AT_FDCWD, /tmp/" + cid[:12] + "-x, O_RDONLY)",
		traceRow + "node E openat(AT_FDCWD, /var/lib/muaddib-launcher/slot-0/record, O_RDONLY)",
		traceRow + "node E execve(0x1 /bin/sh, [\"sh\", \"" + cid + cid[:12] + "\"], [\"A=/var/lib/muaddib-launcher\"])",
	}
	reason, got := publishOne(t, strings.Join(rows, "\n")+"\n", cid)
	if reason != "" {
		t.Fatalf("refused: %s", reason)
	}
	if strings.Contains(got, cid[:12]) || strings.Contains(got, storage) {
		t.Fatalf("leak: %s", got)
	}
	if strings.Count(got, "<container>") != 3 || strings.Count(got, "<storage>") != 2 || strings.Count(got, "\n") != 3 {
		t.Fatalf("rows: %s", got)
	}
}

// Over the size bound the run is not neutral: the reason is TRACE_LIMIT, which the client scores.
func TestTraceOverSizeIsLimit(t *testing.T) {
	row := traceRow + "node E openat(AT_FDCWD, /x, O_RDONLY)\n"
	reason, _ := publishOne(t, strings.Repeat(row, (maxTrace/len(row))+1), id(32))
	if reason != "TRACE_LIMIT" {
		t.Fatalf("reason %q", reason)
	}
	reason, _ = publishOne(t, strings.Repeat(row, (maxTrace/len(row))-1), id(32))
	if reason != "" {
		t.Fatalf("under the bound: %q", reason)
	}
}

func TestTraceOverlongLineIsLimit(t *testing.T) {
	long := traceRow + "node E execve(0x1 /bin/sh, [\"" + strings.Repeat("a", 1<<20) + "\"], [])\n"
	reason, _ := publishOne(t, traceRow+"sh E openat(AT_FDCWD, /x, O_RDONLY)\n"+long, id(32))
	if reason != "TRACE_LIMIT" {
		t.Fatalf("reason %q", reason)
	}
}

// Host-side failures stay TRACE (not scored): no trace directory, or too many runsc files.
func TestTraceHostFailureStaysTrace(t *testing.T) {
	if r := publishTrace(t.TempDir()+"/absent", t.TempDir()+"/trace", id(32)); r != "TRACE" {
		t.Fatalf("absent: %q", r)
	}
	src := t.TempDir()
	for i := 0; i < 33; i++ {
		os.WriteFile(src+"/f"+strings.Repeat("x", i)+".log", []byte("x\n"), 0600)
	}
	if r := publishTrace(src, t.TempDir()+"/trace", id(32)); r != "TRACE" {
		t.Fatalf("files: %q", r)
	}
}
