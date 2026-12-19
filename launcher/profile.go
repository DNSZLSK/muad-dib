package main

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const inbox = "/opt/muaddib/data/sandbox-tarballs"
const storage = "/var/lib/muaddib-launcher"
const image = "muaddib-sandbox"
const maxSource = 50 << 20

// Every sandbox container runs in this systemd slice (deploy/muaddib-sandbox.slice), whose
// memory limit bounds all the sandboxes together. Docker creates a missing slice on the fly,
// without a limit, so a run starts only when the slice has a numeric limit (envelopeLimit).
const envelope = "muaddib-sandbox.slice"
const envelopeMax = "/sys/fs/cgroup/muaddib.slice/" + envelope + "/memory.max"
const envelopeCurrent = "/sys/fs/cgroup/muaddib.slice/" + envelope + "/memory.current"

// An escalation run (1024 MiB) starts only while all the sandboxes together use at most this
// much of the slice (1900 MiB): 1900 - 1024 - 256 of margin.
const escalationAdmission = 620 << 20

// escalationAdmitted reads the current use of the slice; unreadable means not admitted.
func escalationAdmitted(read func(string) ([]byte, error)) (admitted, readable bool) {
	b, e := read(envelopeCurrent)
	if e != nil {
		return false, false
	}
	n, e := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	if e != nil {
		return false, false
	}
	return n <= escalationAdmission, true
}

var readEnvelope = os.ReadFile

func envelopeLimit(read func(string) ([]byte, error)) bool {
	b, e := read(envelopeMax)
	if e != nil {
		return false
	}
	n, e := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return e == nil && n > 0
}

// Compare mount IDs, including bind mounts with the same device number.
func mountID(fd int) string {
	b, _ := os.ReadFile("/proc/self/fdinfo/" + strconv.Itoa(fd))
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "mnt_id:") {
			return l
		}
	}
	return ""
}
func copySource(dir, name, dest string, uid int) error {
	return copyChecked(dir, name, dest, uid, mountID, io.Copy)
}

func copyChecked(dir, name, dest string, uid int, mount func(int) string, copyBytes func(io.Writer, io.Reader) (int64, error)) error {
	bad := errors.New("source")
	if !source.MatchString(name) {
		return bad
	}
	flags := syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	parent, e := syscall.Open(filepath.Dir(dir), flags|syscall.O_DIRECTORY, 0)
	if e != nil {
		return e
	}
	defer syscall.Close(parent)
	d, e := syscall.Openat(parent, filepath.Base(dir), flags|syscall.O_DIRECTORY, 0)
	if e != nil {
		return e
	}
	defer syscall.Close(d)
	m := mount(parent)
	if m == "" || m != mount(d) {
		return bad
	}
	fd, e := syscall.Openat(d, name, flags, 0)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), "source")
	defer f.Close()
	var a, b syscall.Stat_t
	if syscall.Fstat(fd, &a) != nil || a.Mode&syscall.S_IFMT != syscall.S_IFREG || int(a.Uid) != uid || a.Nlink != 1 || a.Size < 1 || a.Size > maxSource || mount(fd) != m {
		return bad
	}
	w, e := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	h := sha256.New()
	n, e := copyBytes(io.MultiWriter(w, h), io.LimitReader(f, maxSource+1))
	if e != nil || n != a.Size || fmt.Sprintf("%x.tgz", h.Sum(nil)) != name || syscall.Fstat(fd, &b) != nil || b.Ctim != a.Ctim || b.Nlink != 1 || w.Chmod(0644) != nil || w.Close() != nil {
		w.Close()
		os.Remove(dest)
		return bad
	}
	return nil
}

func profile(r request, name, host, dns, path string, t map[string]string) []string {
	// Two fixed profiles (decode refuses any other name): ordinary, and escalation for a package
	// that ran out of memory or disk in an ordinary run.
	escalation := r.Profile == "escalation"
	memory, install := "512m", "256m"
	if escalation {
		memory, install = "1024m", "768m"
	}
	a := []string{"run", "--rm", "--name=" + name, "--hostname=" + host, "--network=bridge", "--memory=" + memory, "--cpus=1", "--pids-limit=100", "--cap-drop=ALL"}
	env := func(s string) { a = append(a, "-e", s) }
	if dns != "" {
		a = append(a, "--dns", "127.0.0.1", "--dns-search", ".")
		env("MUADDIB_UPSTREAM_DNS=" + dns)
	}
	a = append(a, "--runtime=runsc", "--cgroup-parent="+envelope)
	env("MUADDIB_GVISOR=1")
	// The escalation container is the first victim when the slice runs out of memory: the
	// ordinary runs, the fresh detections, go on.
	if escalation {
		a = append(a, "--oom-score-adj=1000")
	}
	var file string
	for _, k := range keys {
		v := k + "=" + t[k]
		env(v)
		file += v + "\\n"
	}
	env("CANARY_ENV_CONTENT=" + file)
	env("CANARY_NPMRC_CONTENT=//registry.npmjs.org/:_authToken=" + t["NPM_AUTH_TOKEN"] + "\\n")
	env("CANARY_AWS_CONTENT=[default]\\naws_access_key_id = " + t["AWS_ACCESS_KEY_ID"] + "\\naws_secret_access_key = " + t["AWS_SECRET_ACCESS_KEY"] + "\\nregion = us-east-1\\n")
	key := base64.StdEncoding.EncodeToString(random(64))[:70] + "\\n"
	env("CANARY_SSH_KEY=-----BEGIN OPENSSH PRIVATE KEY-----\\n" + key + key + "-----END OPENSSH PRIVATE KEY-----\\n")
	env("CANARY_GITCONFIG=[user]\\n\tname = John Developer\\n\temail = john.dev@company-internal.example.com\\n[credential]\\n\thelper = store\\n")
	env("NODE_TIMING_OFFSET=0")
	if r.Offset != 0 {
		env(fmt.Sprintf("MUADDIB_FAKETIME=+%dd x1000", r.Offset/24))
		env("MUADDIB_FAKETIME_ACTIVE=1")
	}
	a = append(a, "--cap-add=SETUID", "--cap-add=SETGID", "--cap-add=CHOWN", "--tmpfs", "/tmp:rw,nosuid,size=64m", "--tmpfs", "/sandbox/install:rw,exec,nosuid,size="+install, "--tmpfs", "/home/sandboxuser:rw,noexec,nosuid,size=16m", "--read-only", "--security-opt", "no-new-privileges")
	if path != "" {
		a = append(a, "--mount", "type=bind,src="+path+",dst=/sandbox/target.tgz,readonly")
	}
	return append(a, image, r.Package, r.Mode, r.Version)
}
