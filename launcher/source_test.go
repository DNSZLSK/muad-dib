package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"testing"
)

func TestSource(t *testing.T) {
	dir := t.TempDir()
	dst := t.TempDir() + "/copy"
	name := fmt.Sprintf("%x.tgz", sha256.Sum256([]byte("ok")))
	p := dir + "/" + name
	if err := os.WriteFile(p, []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	if copySource(dir, name, dst, os.Getuid()) != nil {
		t.Fatal()
	}
	if copySource(dir, name, dst+"2", os.Getuid()+1) == nil {
		t.Fatal()
	}
	os.Link(p, p+"2")
	if copySource(dir, name, dst+"3", os.Getuid()) == nil {
		t.Fatal()
	}
	os.Remove(p)
	os.Symlink(p+"2", p)
	if copySource(dir, name, dst+"4", os.Getuid()) == nil {
		t.Fatal()
	}
	os.Remove(p)
	os.WriteFile(p, []byte("no"), 0600)
	if copySource(dir, name, dst+"5", os.Getuid()) == nil {
		t.Fatal()
	}
}
