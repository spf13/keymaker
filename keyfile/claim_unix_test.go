//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly || illumos

package keyfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// A competing first writer that took the freed inode and locked it may be
// about to fill it, so the claim's cleanup must not unlink it.
func TestClaimCleanupRefusesAFileAnotherWriterLocked(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	claimed, cleanup, err := claimFile(path)
	if err != nil || !claimed {
		t.Fatalf("claimFile = %v, %v", claimed, err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()
	cleanup(false)
	if _, err := os.Stat(path); err != nil {
		t.Errorf("cleanup removed a file another writer locked: %v", err)
	}
}

// A symlink put in place of the claim must never be followed: removing the
// name would drop the link, and following it would stat and delete its target.
func TestClaimCleanupRefusesASymlink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	claimed, cleanup, err := claimFile(path)
	if err != nil || !claimed {
		t.Fatalf("claimFile = %v, %v", claimed, err)
	}
	victim := filepath.Join(dir, "victim.env")
	if err := os.WriteFile(victim, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, path); err != nil {
		t.Fatal(err)
	}
	for _, held := range []bool{false, true} {
		cleanup(held)
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("held=%v: cleanup removed the symlink: %v", held, err)
		}
		if _, err := os.Stat(victim); err != nil {
			t.Errorf("held=%v: cleanup followed the symlink: %v", held, err)
		}
	}
}

// An untouched claim is an empty 0600 file nobody wrote, which the next run
// would take for a configured secret file: the cleanup removes it, whether or
// not the caller still holds the flock. Without flock nothing is removed
// (claim_other.go leaves the file), so this lives in the unix test file.
func TestClaimCleanupRemovesAnUntouchedClaim(t *testing.T) {
	dir := t.TempDir()
	for _, held := range []bool{false, true} {
		path := filepath.Join(dir, fmt.Sprintf(".empty-%v.env", held))
		claimed, cleanup, err := claimFile(path)
		if err != nil || !claimed {
			t.Fatalf("claimFile = %v, %v", claimed, err)
		}
		cleanup(held)
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("held=%v: an untouched claimed file was left behind: %v", held, err)
		}
	}
}
