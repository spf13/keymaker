// Package keyfile orchestrates one rotation: read the file, rewrite the
// key's line, back the old bytes up, write the new bytes, and optionally
// restart the service that consumes them.
package keyfile

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/spf13/keymaker/confedit"
	"github.com/spf13/keymaker/secret"
	"github.com/spf13/keymaker/target"
)

// Request is one change to one key.
type Request struct {
	Target target.Target
	Key    string
	Value  secret.Value
	// Policy says whether the key must be new, must already exist, or
	// either.
	Policy Policy
	// CreateFile creates the target when it does not exist yet. Without it
	// a missing file is an error.
	CreateFile bool
	// KeepMode keeps the file's current mode instead of setting 0600.
	KeepMode bool
	// Preview reports the change without writing the file or a backup.
	Preview bool
	// Restart names a systemd unit to restart after a successful write.
	Restart string
	// Progress, when set, receives one line per phase (reading, backing up,
	// writing, restarting). It never receives the value.
	Progress func(string)
}

// Policy constrains what Set may do with the key.
type Policy int

const (
	// Upsert creates the key when it is missing and replaces it otherwise.
	Upsert Policy = iota
	// CreateOnly refuses a key the file already has.
	CreateOnly
	// UpdateOnly refuses a key the file does not have.
	UpdateOnly
)

// Action is what happened to the key.
type Action string

const (
	// Created means the key was appended.
	Created Action = "created"
	// Updated means the key's value was replaced.
	Updated Action = "updated"
	// Unchanged means the file already held this value; nothing was written.
	Unchanged Action = "unchanged"
)

// Result reports what happened. It never contains the value.
type Result struct {
	Key    string
	File   string
	Action Action
	// Line is the 1-based line that holds the key after the change.
	Line int
	// ModeBefore and ModeAfter are the file's permission bits around the
	// write; they differ when keymaker tightens the file to 0600.
	ModeBefore os.FileMode
	ModeAfter  os.FileMode
	Backup     string
	Preview    bool
	Restart    string
	Restarted  string
	// NewFile reports that the target did not exist and Set created it.
	NewFile bool
}

// Changed reports whether the file's bytes change.
func (r Result) Changed() bool { return r.Action != Unchanged }

// stopCause reports a canceled context in the user's terms: a deadline is
// --timeout, while a plain cancel (a signal, or a library caller) is not.
func stopCause(ctx context.Context) error {
	cause := context.Cause(ctx)
	if errors.Is(cause, context.DeadlineExceeded) {
		return fmt.Errorf("gave up after --timeout: %w", cause)
	}
	return fmt.Errorf("stopped: %w", cause)
}

func (req Request) progress(format string, args ...any) {
	if req.Progress != nil {
		req.Progress(fmt.Sprintf(format, args...))
	}
}

// Set applies req. On an error after the backup was written, Result still
// carries the backup path so the caller can point at the old bytes.
func Set(ctx context.Context, req Request) (Result, error) {
	res := Result{Key: req.Key, File: req.Target.String(), Preview: req.Preview, Restart: req.Restart}
	if err := confedit.ValidateKey(req.Key); err != nil {
		return res, err
	}
	if err := ctx.Err(); err != nil {
		return res, stopCause(ctx)
	}
	// Serialize local read-modify-write rotations targeting the same file so
	// concurrent callers cannot lose updates. The lock is released before
	// optional service restarts.
	var unlock func()
	var claimed, relocked bool
	if !req.Preview && !req.Target.Remote() {
		var err error
		unlock, err = localLocks.lock(ctx, req.Target.Path())
		if err != nil {
			if ctx.Err() != nil {
				return res, stopCause(ctx)
			}
			return res, err
		}
		defer func() {
			if unlock != nil {
				unlock()
			}
		}()
		if req.CreateFile {
			// A lock on a file that does not exist covers no inode, so two
			// first-ever writers could each build a file with only their
			// own key. Create the file exclusively first, then take the
			// flock on the inode that now exists; the loser re-locks and
			// reads the winner's file.
			var cleanup func(bool)
			claimed, cleanup, err = claimFile(req.Target.Path())
			if err != nil {
				return res, err
			}
			if claimed {
				// A failed run must not leave the empty file the claim
				// created, including a failed re-lock below: the cleanup
				// re-locks before removing, and leaves the file alone when
				// it cannot prove the file is still the claim's.
				defer func() { cleanup(relocked) }()
			}
			unlock()
			unlock = nil
			unlock, err = localLocks.lock(ctx, req.Target.Path())
			if err != nil {
				if ctx.Err() != nil {
					return res, stopCause(ctx)
				}
				return res, err
			}
			relocked = true
		}
	}
	req.progress("reading %s", res.File)
	cur, err := req.Target.Read(ctx)
	if err != nil {
		if !req.CreateFile || !errors.Is(err, fs.ErrNotExist) {
			return res, err
		}
		// A file that does not exist yet is an empty document: the key can
		// be created, and there is nothing to back up.
		cur = target.File{}
		res.NewFile = true
	}
	if claimed && len(cur.Data) == 0 {
		res.NewFile = true
	}
	defer clear(cur.Data)
	res.ModeBefore = cur.Mode
	res.ModeAfter = cur.Mode
	doc, err := confedit.Parse(cur.Data)
	if err != nil {
		return res, fmt.Errorf("parsing %s: %w", res.File, err)
	}
	found, err := doc.Find(req.Key)
	if err != nil {
		return res, fmt.Errorf("%s: %w", res.File, err)
	}
	switch {
	case req.Policy == CreateOnly && found.Line > 0:
		res.Line = found.Line
		return res, fmt.Errorf("%w: %s is on line %d of %s", confedit.ErrKeyExists, req.Key, found.Line, res.File)
	case req.Policy == UpdateOnly && found.Line == 0:
		return res, fmt.Errorf("%w: %s in %s", confedit.ErrMissingKey, req.Key, res.File)
	}
	changed, err := doc.Set(req.Key, req.Value, true)
	if err != nil {
		return res, fmt.Errorf("%s: %w", res.File, err)
	}
	res.Line = found.Line
	res.Action = Updated
	if found.Line == 0 {
		res.Line = doc.Lines()
		res.Action = Created
	}
	if !changed {
		res.Action = Unchanged
		return res, nil
	}
	mode := os.FileMode(0o600)
	if req.KeepMode && !res.NewFile {
		mode = cur.Mode
	}
	res.ModeAfter = mode
	if req.Preview {
		// No backup path is reported: none is written, and a hypothetical
		// name would not match the one a later real run uses.
		return res, nil
	}
	// A deadline that passed while the file and value were being read must
	// not turn into a write, a backup, or a restart after it.
	if err := ctx.Err(); err != nil {
		return res, stopCause(ctx)
	}
	if !res.NewFile {
		req.progress("backing up %s", res.File)
		bak, err := req.Target.Backup(ctx, cur.Data)
		if err != nil {
			return res, err
		}
		res.Backup = bak
		if err := ctx.Err(); err != nil {
			return res, fmt.Errorf("%w (backup kept at %s)", stopCause(ctx), bak)
		}
	}
	req.progress("writing %s", res.File)
	out := doc.Bytes()
	err = req.Target.Write(ctx, out, mode)
	clear(out)
	if err != nil {
		if res.Backup != "" {
			return res, fmt.Errorf("%w (backup kept at %s)", err, res.Backup)
		}
		return res, err
	}
	if unlock != nil {
		unlock()
		unlock = nil
	}
	if req.Restart != "" {
		req.progress("restarting %s", req.Restart)
		state, err := req.Target.Restart(ctx, req.Restart)
		if err != nil {
			return res, err
		}
		res.Restarted = state
	}
	return res, nil
}

// removeClaimHeld removes a claim while its inode flock is held: only while
// path still names the claim's inode and that file is still empty. Lstat,
// never Stat, so a symlink placed at path is left alone. Another first writer
// can take a freed inode and fill it, and removing it then would delete that
// writer's key.
func removeClaimHeld(path string, claim os.FileInfo) {
	cur, err := os.Lstat(path)
	if err != nil || !os.SameFile(claim, cur) || cur.Size() != 0 {
		return
	}
	_ = os.Remove(path)
}

// claimFile creates path exclusively when it is missing, mode 600, and
// reports whether this call created it. Any other failure is left for the
// read or write to report with its own context. The cleanup takes whether the
// caller holds the inode flock: held, it trusts the lock and checks the inode;
// not held, it re-locks the inode non-blockingly first, so it never unlinks a
// file a competing writer has taken. A failed close cleans up the same way,
// and only when the inode is known.
func claimFile(path string) (bool, func(locked bool), error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		// Exists, or an error the read or write will report with context.
		return false, nil, nil
	}
	fi, statErr := f.Stat()
	if err := f.Close(); err != nil {
		if statErr == nil {
			// The inode is known: remove the empty 0600 file the claim
			// created, which untouched would look like a configured
			// secret file on the next run, but only while the name still
			// reaches that inode, so a file swapped in at the path after
			// the close survives.
			removeClaimUnlocked(path, fi)
		}
		// Without the inode nothing proves the name still reaches the
		// claim: leave the leftover for the next read to report.
		return true, nil, err
	}
	if statErr != nil {
		// Without the inode there is nothing to prove the name still
		// reaches the claim, so leave it in place rather than unlink a
		// file a competing writer may have taken. The next read reports
		// the leftover.
		return true, func(bool) {}, nil
	}
	return true, func(locked bool) {
		if locked {
			removeClaimHeld(path, fi)
			return
		}
		removeClaimUnlocked(path, fi)
	}, nil
}

// CheckResult reports what check found. It never contains the value.
type CheckResult struct {
	Key               string
	File              string
	Line              int
	Present           bool
	NonEmpty          bool
	Mode              os.FileMode
	Backup            string
	DiffersFromBackup bool
}

// Check reports whether key is present and non-empty in the target file, the
// file's mode, and whether the file differs from its newest backup.
func Check(ctx context.Context, t target.Target, key string) (CheckResult, error) {
	res := CheckResult{Key: key, File: t.String()}
	if err := confedit.ValidateKey(key); err != nil {
		return res, err
	}
	if err := ctx.Err(); err != nil {
		return res, stopCause(ctx)
	}
	cur, err := t.Read(ctx)
	if err != nil {
		return res, err
	}
	defer clear(cur.Data)
	res.Mode = cur.Mode
	doc, err := confedit.Parse(cur.Data)
	if err != nil {
		return res, fmt.Errorf("parsing %s: %w", res.File, err)
	}
	found, err := doc.Find(key)
	if err != nil {
		return res, fmt.Errorf("%s: %w", res.File, err)
	}
	res.Line = found.Line
	res.Present = found.Line > 0
	res.NonEmpty = res.Present && !found.Empty
	backups, err := t.Backups(ctx)
	if err != nil {
		return res, fmt.Errorf("listing backups of %s: %w", res.File, err)
	}
	if len(backups) == 0 {
		return res, nil
	}
	res.Backup = backups[len(backups)-1]
	old, err := t.ReadFile(ctx, res.Backup)
	if err != nil {
		return res, fmt.Errorf("reading backup %s: %w", res.Backup, err)
	}
	defer clear(old)
	res.DiffersFromBackup = !bytes.Equal(cur.Data, old)
	return res, nil
}

// List returns the keys in the target file, in file order, without values.
func List(ctx context.Context, t target.Target) ([]confedit.Key, error) {
	if err := ctx.Err(); err != nil {
		return nil, stopCause(ctx)
	}
	data, err := t.ReadData(ctx)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	doc, err := confedit.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("parsing %s: %w", t, err)
	}
	keys, err := doc.Keys()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", t, err)
	}
	return keys, nil
}
