// Package keyfile orchestrates one rotation: read the file, rewrite the
// key's line, back the old bytes up, write the new bytes, and optionally
// restart the service that consumes them.
package keyfile

import (
	"bytes"
	"context"
	"errors"
	"fmt"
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
	// Create adds a key the file must not have yet; otherwise the key must
	// already exist and its value is replaced.
	Create bool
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
	}
	req.progress("reading %s", res.File)
	cur, err := req.Target.Read(ctx)
	if err != nil {
		return res, err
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
	case req.Create && found.Line > 0:
		res.Line = found.Line
		return res, fmt.Errorf("%w: %s is on line %d of %s", confedit.ErrKeyExists, req.Key, found.Line, res.File)
	case !req.Create && found.Line == 0:
		return res, fmt.Errorf("%w: %s in %s", confedit.ErrMissingKey, req.Key, res.File)
	}
	changed, err := doc.Set(req.Key, req.Value, req.Create)
	if err != nil {
		return res, fmt.Errorf("%s: %w", res.File, err)
	}
	res.Line = found.Line
	res.Action = Updated
	if req.Create {
		res.Line = doc.Lines()
		res.Action = Created
	}
	if !changed {
		res.Action = Unchanged
		return res, nil
	}
	mode := os.FileMode(0o600)
	if req.KeepMode {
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
	req.progress("backing up %s", res.File)
	bak, err := req.Target.Backup(ctx, cur.Data)
	if err != nil {
		return res, err
	}
	res.Backup = bak
	if err := ctx.Err(); err != nil {
		return res, fmt.Errorf("%w (backup kept at %s)", stopCause(ctx), bak)
	}
	req.progress("writing %s", res.File)
	out := doc.Bytes()
	err = req.Target.Write(ctx, out, mode)
	clear(out)
	if err != nil {
		return res, fmt.Errorf("%w (backup kept at %s)", err, bak)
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
	cur, err := t.Read(ctx)
	if err != nil {
		return nil, err
	}
	defer clear(cur.Data)
	doc, err := confedit.Parse(cur.Data)
	if err != nil {
		return nil, fmt.Errorf("parsing %s: %w", t, err)
	}
	keys, err := doc.Keys()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", t, err)
	}
	return keys, nil
}
