//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly || illumos

package keyfile

import (
	"os"
	"syscall"
)

// removeClaimUnlocked removes path only while it still names claim's empty
// inode. It takes a non-blocking exclusive flock first, so no writer following
// the same protocol can fill the file between the checks and the unlink, and it
// opens with O_NOFOLLOW|O_NONBLOCK, so a symlink put in place of the claim is
// never followed and a FIFO put in its place is never waited on. It leaves the
// file alone whenever any step cannot be done safely.
func removeClaimUnlocked(path string, claim os.FileInfo) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return
	}
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !os.SameFile(claim, fi) || fi.Size() != 0 {
		return
	}
	// A rename replaces the name while the locked inode stays put, so
	// confirm the name still names the inode the lock covers.
	cur, err := os.Lstat(path)
	if err != nil || !os.SameFile(fi, cur) {
		return
	}
	_ = os.Remove(path)
}
