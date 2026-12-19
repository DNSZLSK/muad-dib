package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"regexp"
	"unicode/utf8"
)

type request struct {
	Package, Version, Mode string
	Tarball                *string
	Timeout, Offset        int
	// Profile names the resource profile of the run: "ordinary" (the default when absent) or
	// "escalation". The limits themselves are fixed in profile(), never taken from the request.
	Profile string
}

const segment = "[a-z0-9][a-z0-9._~-]*"
const num = "(0|[1-9][0-9]*)"
const pre = "(" + num + "|[0-9]*[A-Za-z-][A-Za-z0-9-]*)"

var pkg = regexp.MustCompile("^(@" + segment + "/)?" + segment + "$")
var version = regexp.MustCompile("^" + num + "[.]" + num + "[.]" + num + "(-" + pre + "([.]" + pre + ")*)?([+][A-Za-z0-9-]+([.][A-Za-z0-9-]+)*)?$")
var source = regexp.MustCompile("^[a-f0-9]{64}[.]tgz$")

func frame(rd io.Reader) (request, string) {
	var n uint32
	if binary.Read(rd, binary.BigEndian, &n) != nil || n == 0 || n > 4096 {
		return request{}, "FRAME"
	}
	b, e := io.ReadAll(io.LimitReader(rd, int64(n)+1))
	if e != nil || len(b) != int(n) || !utf8.Valid(b) {
		return request{}, "FRAME"
	}
	return decode(b)
}
func decode(b []byte) (r request, reason string) {
	var v int
	var op string
	fields := map[string]any{"op": &op, "v": &v, "package": &r.Package, "version": &r.Version, "tarballPath": &r.Tarball, "mode": &r.Mode, "timeoutMs": &r.Timeout, "offsetHours": &r.Offset, "profile": &r.Profile}
	profileSet := false
	d := json.NewDecoder(bytes.NewReader(b))
	if t, e := d.Token(); e != nil || t != json.Delim('{') {
		return r, "SCHEMA"
	}
	for d.More() {
		key, e := d.Token()
		k, ok := key.(string)
		target := fields[k]
		var raw json.RawMessage
		if e != nil || !ok || target == nil || d.Decode(&raw) != nil || string(raw) == "null" && k != "tarballPath" || json.Unmarshal(raw, target) != nil {
			return r, "SCHEMA"
		}
		if k == "profile" {
			profileSet = true
		}
		delete(fields, k)
	}
	// The profile is optional: clients older than the escalation profile do not send it.
	delete(fields, "profile")
	if !profileSet {
		r.Profile = "ordinary"
	}
	if t, e := d.Token(); e != nil || t != json.Delim('}') || len(fields) != 0 || int(d.InputOffset()) != len(b) || v != 1 || op != "RunSandbox" {
		return r, "SCHEMA"
	}
	if len(r.Package) > 214 || !pkg.MatchString(r.Package) || len(r.Version) > 64 || !version.MatchString(r.Version) {
		return r, "SPEC"
	}
	if r.Profile != "ordinary" && r.Profile != "escalation" {
		return r, "POLICY"
	}
	if r.Mode != "permissive" || r.Timeout != 90000 && r.Timeout != 120000 || r.Offset != 0 && r.Offset != 72 && r.Offset != 168 {
		return r, "POLICY"
	}
	if r.Tarball != nil && !source.MatchString(*r.Tarball) {
		return r, "SOURCE"
	}
	return r, ""
}
func random(n int) []byte { b := make([]byte, n); rand.Read(b); return b }
func id(n int) string     { return hex.EncodeToString(random(n)) }
