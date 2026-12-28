//go:build linux && (amd64 || arm64)

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestMovementExcludesMetadataIdentityAndOtherErrors(t *testing.T) {
	root := t.TempDir()
	fd, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err = syscall.Fstat(fd, &st); err != nil {
		t.Fatal(err)
	}
	if err = stableDir(fd, st); err != nil {
		t.Fatal(err)
	}
	st.Mtim.Sec--
	if !moving(stableDir(fd, st)) {
		t.Fatal("missed changed directory timestamp")
	}
	for _, change := range []func(*syscall.Stat_t){
		func(s *syscall.Stat_t) { s.Mode ^= 1 },
		func(s *syscall.Stat_t) { s.Uid++ },
		func(s *syscall.Stat_t) { s.Gid++ },
		func(s *syscall.Stat_t) { s.Ino++ },
		func(s *syscall.Stat_t) { s.Dev++ },
		func(s *syscall.Stat_t) { s.Nlink++ },
	} {
		prior := st
		change(&prior)
		if err = stableDir(fd, prior); err == nil || moving(err) {
			t.Fatal("changed identity or metadata must refuse")
		}
	}
	if err = os.Symlink("absent", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		kind uint8
		want bool
	}{
		{"next-payload", syscall.DT_REG, true},
		{"lost+found", syscall.DT_REG, false},
		{"missing", syscall.DT_DIR, false},
		{"link", syscall.DT_REG, false},
	} {
		_, _, err = open(fd, row{name: test.name, kind: test.kind}, st.Dev)
		if err == nil || moving(err) != test.want {
			t.Fatalf("unexpected classification for %s: %v", test.name, err)
		}
	}
}

func TestCanonicalRangesAndByteNames(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"a", "a."} {
		path := filepath.Join(root, name)
		if err := os.Mkdir(path, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0755); err != nil {
			t.Fatal(err)
		}
	}
	names := []string{"a!", "a/o\tne", "a/\xff", "a./file", "z"}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(root, name), []byte("v"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(root, &fs); err != nil {
		t.Fatal(err)
	}
	if fs.Type != 0xef53 {
		t.Skip("requires an ext4 temporary directory")
	}
	var rows []string
	uid, gid := os.Getuid(), os.Getgid()
	data := sha256.Sum256([]byte("v"))
	// Spell out the order independently of the scanner. The rows for a! and a./file
	// sort between a and its children, and raw 0xff sorts by its escaped spelling.
	for _, k := range []string{"d:a", "f:a!", "d:a.", "f:a./file", "f:a/\\xff", "f:a/o\\tne", "f:z"} {
		if k[0] == 'd' {
			rows = append(rows, fmt.Sprintf("d\t%s\t755\t%d\t%d", k[2:], uid, gid))
		} else {
			rows = append(rows, fmt.Sprintf("f\t%s\t1\t%x\t600\t%d\t%d", k[2:], data, uid, gid))
		}
	}
	expected := sha256.Sum256([]byte(strings.Join(rows, "\n")))
	for _, workers := range []int{1, 2, 4, 8, 16} {
		result, err := scan(root, t.TempDir(), workers, 16<<20, false)
		if err != nil {
			t.Fatal(err)
		}
		if result["sha256"] != hex.EncodeToString(expected[:]) || result["files"] != int64(len(names)) {
			t.Fatalf("%d workers produced a different manifest: %v", workers, result)
		}
	}
	out, err := os.CreateTemp(t.TempDir(), "canonical")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if _, err = scanTo(root, t.TempDir(), 4, 16<<20, false, out); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(out.Name())
	if err != nil || string(got) != strings.Join(rows, "\n")+"\n" {
		t.Fatalf("bad retained manifest: %q %v", got, err)
	}
	// The retained file includes the final LF that the digest omits. A budget one
	// byte below its encoded length must fail even with a single worker.
	if _, err = scanTo(root, t.TempDir(), 1, int64(len(got)-1), false, out); !errors.Is(err, scratchFull) {
		t.Fatalf("manifest exceeded quota: %v", err)
	}
	entries, _ := os.ReadDir(root)
	if _, err := scan(root, root, 2, 1024, false); err == nil || !strings.Contains(err.Error(), "outside") {
		t.Fatalf("accepted customer scratch: %v", err)
	}
	after, _ := os.ReadDir(root)
	if len(after) != len(entries) {
		t.Fatal("customer tree changed")
	}
	scratch := t.TempDir()
	_, err = scan(root, scratch, 2, 1, false)
	if !errors.Is(err, scratchFull) {
		t.Fatalf("expected quota refusal: %v", err)
	}
	if _, err = scan(root, scratch, 2, 16<<20, false); err != nil {
		t.Fatalf("retry after quota failure: %v", err)
	}
	remaining, err := os.ReadDir(scratch)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("scratch cleanup: %v, %v", remaining, err)
	}
	if err = os.Symlink("z", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err = scan(root, t.TempDir(), 4, 16<<20, false); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink refusal: %v", err)
	}
}
