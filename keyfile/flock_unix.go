//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly || illumos

package keyfile

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"sync"
	"syscall"
	"time"
)

// lockFileProcess acquires an advisory exclusive flock on the live inode of
// path without creating any sidecar lock file. Because Target.Write replaces
// path via atomic rename, the loop re-verifies os.SameFile after locking and
// retries if another process replaced the file while we waited.
func lockFileProcess(ctx context.Context, path string) (func(), error) {
	backoff := 2 * time.Millisecond
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		fi0, err := os.Stat(path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
				// Let Target.Read report the canonical open/stat error.
				return func() {}, nil
			}
			return nil, err
		}
		if !fi0.Mode().IsRegular() {
			// Do not open/lock FIFOs or directories; let Target.Read fail cleanly.
			return func() {}, nil
		}

		f, err := os.Open(path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if errors.Is(err, fs.ErrPermission) {
				return func() {}, nil
			}
			return nil, err
		}
		fstat, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return nil, err
		}
		if !fstat.Mode().IsRegular() {
			_ = f.Close()
			return func() {}, nil
		}

		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			_ = f.Close()
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
			if backoff < 20*time.Millisecond {
				backoff *= 2
			}
			continue
		}
		if errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EOPNOTSUPP) {
			// Filesystem does not support flock; fall back to in-process lock.
			_ = f.Close()
			return func() {}, nil
		}
		if err != nil {
			_ = f.Close()
			return nil, err
		}

		// Confirm the locked fd is still the live inode at path (another
		// process may have atomically renamed a replacement before we won).
		pstat, err := os.Stat(path)
		if err != nil || !os.SameFile(fstat, pstat) {
			_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
			_ = f.Close()
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return nil, err
			}
			backoff = 2 * time.Millisecond
			continue
		}

		var once sync.Once
		return func() {
			once.Do(func() {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				_ = f.Close()
			})
		}, nil
	}
}
