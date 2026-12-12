package keyfile

import (
	"context"
	"path/filepath"
	"sync"
)

// localLocks serializes read-modify-write rotations targeting the same local
// canonical path so concurrent callers cannot clobber each other's updates.
// On Unix, lock also acquires an advisory flock on the live inode (with
// post-lock SameFile verification) so separate keymaker CLI processes on the
// same host serialize without creating sidecar lock files. Remote SSH targets
// and cross-process Windows invocations remain caller-serialized.
// Entries are reference-counted and deleted when idle.
var localLocks fileLocker

type lockEntry struct {
	ch   chan struct{} // cap 1; holds a token when unlocked
	refs int
}

type fileLocker struct {
	mu      sync.Mutex
	entries map[string]*lockEntry
}

func (l *fileLocker) lock(ctx context.Context, path string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key := canonicalLockKey(path)
	l.mu.Lock()
	if l.entries == nil {
		l.entries = make(map[string]*lockEntry)
	}
	e := l.entries[key]
	if e == nil {
		e = &lockEntry{ch: make(chan struct{}, 1)}
		e.ch <- struct{}{}
		l.entries[key] = e
	}
	e.refs++
	l.mu.Unlock()

	select {
	case <-e.ch:
		if err := ctx.Err(); err != nil {
			l.release(key, e, true)
			return nil, err
		}
		unlockProc, err := lockFileProcess(ctx, key)
		if err != nil {
			l.release(key, e, true)
			return nil, err
		}
		var once sync.Once
		return func() {
			once.Do(func() {
				unlockProc()
				l.release(key, e, true)
			})
		}, nil
	case <-ctx.Done():
		l.release(key, e, false)
		return nil, ctx.Err()
	}
}

func (l *fileLocker) release(key string, e *lockEntry, acquired bool) {
	l.mu.Lock()
	if acquired {
		e.ch <- struct{}{}
	}
	e.refs--
	if e.refs == 0 {
		delete(l.entries, key)
	}
	l.mu.Unlock()
}

func (l *fileLocker) activeCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

func canonicalLockKey(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = filepath.Clean(path)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved
	}
	if dir, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
		return filepath.Join(dir, filepath.Base(abs))
	}
	return abs
}
