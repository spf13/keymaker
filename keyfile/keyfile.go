// Package keyfile orchestrates one rotation: read the file, rewrite the
// key's line, back the old bytes up, write the new bytes, and optionally
// restart the service that consumes them.
package keyfile

import (
	"bytes"
	"context"
	"fmt"
	"os"

	"github.com/spf13/rotkey/confedit"
	"github.com/spf13/rotkey/secret"
	"github.com/spf13/rotkey/target"
)

// Request is one rotation.
type Request struct {
	Target target.Target
	Key    string
	Value  secret.Value
	// Add appends the key when it is missing.
	Add bool
	// KeepMode keeps the file's current mode instead of setting 0600.
	KeepMode bool
	// Preview reports the change without writing the file or a backup.
	Preview bool
	// Restart names a systemd unit to restart after a successful write.
	Restart string
}

// Result reports what happened. It never contains the value.
type Result struct {
	Key       string
	File      string
	Changed   bool
	Backup    string
	Preview   bool
	Restarted string
}

// Set applies req. On an error after the backup was written, Result still
// carries the backup path so the caller can point at the old bytes.
func Set(ctx context.Context, req Request) (Result, error) {
	res := Result{Key: req.Key, File: req.Target.String()}
	if err := confedit.ValidateKey(req.Key); err != nil {
		return res, err
	}
	cur, err := req.Target.Read(ctx)
	if err != nil {
		return res, err
	}
	doc, err := confedit.Parse(cur.Data)
	if err != nil {
		return res, fmt.Errorf("parsing %s: %w", res.File, err)
	}
	changed, err := doc.Set(req.Key, req.Value, req.Add)
	if err != nil {
		return res, fmt.Errorf("%s: %w", res.File, err)
	}
	res.Changed = changed
	if !changed {
		return res, nil
	}
	mode := os.FileMode(0o600)
	if req.KeepMode {
		mode = cur.Mode
	}
	if req.Preview {
		res.Preview = true
		// No backup path is reported: none is written, and a hypothetical
		// name would not match the one a later real run uses.
		return res, nil
	}
	bak, err := req.Target.Backup(ctx, cur.Data)
	if err != nil {
		return res, err
	}
	res.Backup = bak
	if err := req.Target.Write(ctx, doc.Bytes(), mode); err != nil {
		return res, fmt.Errorf("%w (backup kept at %s)", err, bak)
	}
	if req.Restart != "" {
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
	cur, err := t.Read(ctx)
	if err != nil {
		return res, err
	}
	res.Mode = cur.Mode
	doc, err := confedit.Parse(cur.Data)
	if err != nil {
		return res, fmt.Errorf("parsing %s: %w", res.File, err)
	}
	present, nonEmpty, err := doc.Lookup(key)
	if err != nil {
		return res, fmt.Errorf("%s: %w", res.File, err)
	}
	res.Present = present
	res.NonEmpty = nonEmpty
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
	res.DiffersFromBackup = !bytes.Equal(cur.Data, old)
	return res, nil
}
