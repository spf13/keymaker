package keyfile

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/keymaker/confedit"
	"github.com/spf13/keymaker/secret"
	"github.com/spf13/keymaker/target"
)

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// checkPerm asserts POSIX permission bits. Windows only has a read-only bit,
// so every writable file reports 0666 there and mode checks are skipped.
func checkPerm(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	if got := mode(t, path); got != want {
		t.Errorf("mode of %s = %o, want %o", path, got, want)
	}
}

func TestSetLocal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.env")
	writeFile(t, path, "KEY=old\nOTHER=1\n", 0o644)
	tgt, err := target.Parse(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	res, err := Set(ctx, Request{Target: tgt, Key: "KEY", Value: secret.New("new")})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Changed() || res.Backup == "" || res.File != path {
		t.Fatalf("Result = %+v", res)
	}
	if got := readFile(t, path); got != "KEY=new\nOTHER=1\n" {
		t.Errorf("file = %q", got)
	}
	checkPerm(t, path, 0o600)
	if got := readFile(t, res.Backup); got != "KEY=old\nOTHER=1\n" {
		t.Errorf("backup = %q", got)
	}
	checkPerm(t, res.Backup, 0o600)
	if !strings.HasPrefix(filepath.Base(res.Backup), "app.env.bak-keymaker-") {
		t.Errorf("backup name = %q", res.Backup)
	}

	// A second run must not overwrite the first backup.
	res2, err := Set(ctx, Request{Target: tgt, Key: "KEY", Value: secret.New("newer")})
	if err != nil {
		t.Fatal(err)
	}
	if res2.Backup == res.Backup {
		t.Errorf("second run reused backup %q", res2.Backup)
	}
	if got := readFile(t, res.Backup); got != "KEY=old\nOTHER=1\n" {
		t.Errorf("first backup was overwritten: %q", got)
	}
	if got := readFile(t, res2.Backup); got != "KEY=new\nOTHER=1\n" {
		t.Errorf("second backup = %q", got)
	}
}

func TestSetKeepMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.env")
	writeFile(t, path, "KEY=old\n", 0o640)
	tgt, _ := target.Parse(path)
	if _, err := Set(context.Background(), Request{Target: tgt, Key: "KEY", Value: secret.New("new"), KeepMode: true}); err != nil {
		t.Fatal(err)
	}
	checkPerm(t, path, 0o640)
}

func TestSetPreview(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.env")
	writeFile(t, path, "KEY=old\n", 0o600)
	tgt, _ := target.Parse(path)
	res, err := Set(context.Background(), Request{Target: tgt, Key: "KEY", Value: secret.New("new"), Preview: true})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Preview || !res.Changed() {
		t.Fatalf("Result = %+v", res)
	}
	if res.Backup != "" {
		t.Errorf("preview reported a backup path %q; nothing is written", res.Backup)
	}
	if got := readFile(t, path); got != "KEY=old\n" {
		t.Errorf("preview wrote the file: %q", got)
	}
	if matches, _ := filepath.Glob(path + ".bak-keymaker-*"); len(matches) != 0 {
		t.Errorf("preview wrote backups: %v", matches)
	}
}

func TestSetUnchanged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.env")
	writeFile(t, path, "KEY=same\n", 0o600)
	tgt, _ := target.Parse(path)
	res, err := Set(context.Background(), Request{Target: tgt, Key: "KEY", Value: secret.New("same")})
	if err != nil {
		t.Fatal(err)
	}
	if res.Changed() || res.Backup != "" {
		t.Errorf("unchanged value produced %+v", res)
	}
}

func TestSetAdd(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.env")
	writeFile(t, path, "OTHER=1\n", 0o600)
	tgt, _ := target.Parse(path)
	res, err := Set(context.Background(), Request{Target: tgt, Key: "KEY", Value: secret.New("v")})
	if err != nil || res.Action != Created || !res.Changed() {
		t.Fatalf("upsert of a missing key = %+v, err = %v", res, err)
	}
	res, err = Set(context.Background(), Request{Target: tgt, Key: "KEY", Value: secret.New("v"), Policy: CreateOnly})
	if !errors.Is(err, confedit.ErrKeyExists) {
		t.Fatalf("create of an existing key = %+v, err = %v, want ErrKeyExists", res, err)
	}
	if got := readFile(t, path); got != "OTHER=1\nKEY=v\n" {
		t.Errorf("file = %q", got)
	}
}

func TestCheckLocal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.env")
	writeFile(t, path, "KEY=old\n", 0o644)
	tgt, _ := target.Parse(path)
	ctx := context.Background()

	res, err := Check(ctx, tgt, "KEY")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Present || !res.NonEmpty || res.Backup != "" || (runtime.GOOS != "windows" && res.Mode != 0o644) {
		t.Fatalf("Result = %+v", res)
	}

	if _, err := Set(ctx, Request{Target: tgt, Key: "KEY", Value: secret.New("new")}); err != nil {
		t.Fatal(err)
	}
	res, err = Check(ctx, tgt, "KEY")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Present || !res.NonEmpty || (runtime.GOOS != "windows" && res.Mode != 0o600) {
		t.Fatalf("Result = %+v", res)
	}
	if res.Backup == "" || !res.DiffersFromBackup {
		t.Errorf("after a set, want differs-from-backup; got %+v", res)
	}

	res, err = Check(ctx, tgt, "ABSENT")
	if err != nil {
		t.Fatal(err)
	}
	if res.Present || res.NonEmpty {
		t.Errorf("absent key reported %+v", res)
	}
}

func TestCreateAndUpdateContracts(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.env")
	writeFile(t, path, "A=1\nKEY=old\n", 0o600)
	tgt, _ := target.Parse(path)
	ctx := context.Background()

	if _, err := Set(ctx, Request{Target: tgt, Key: "KEY", Value: secret.New("v"), Policy: CreateOnly}); !errors.Is(err, confedit.ErrKeyExists) {
		t.Errorf("create of existing key: err = %v, want ErrKeyExists", err)
	}
	if _, err := Set(ctx, Request{Target: tgt, Key: "NEW", Value: secret.New("v"), Policy: UpdateOnly}); !errors.Is(err, confedit.ErrMissingKey) {
		t.Errorf("update of missing key: err = %v, want ErrMissingKey", err)
	}
	if got := readFile(t, path); got != "A=1\nKEY=old\n" {
		t.Fatalf("refused changes wrote the file: %q", got)
	}
	res, err := Set(ctx, Request{Target: tgt, Key: "KEY", Value: secret.New("v")})
	if err != nil || res.Action != Updated || res.Line != 2 {
		t.Errorf("update = %+v, %v", res, err)
	}
	res, err = Set(ctx, Request{Target: tgt, Key: "NEW", Value: secret.New("n"), Policy: CreateOnly})
	if err != nil || res.Action != Created || res.Line != 3 {
		t.Errorf("create = %+v, %v", res, err)
	}
	res, err = Set(ctx, Request{Target: tgt, Key: "NEW", Value: secret.New("n")})
	if err != nil || res.Action != Unchanged || res.Backup != "" {
		t.Errorf("same value = %+v, %v", res, err)
	}
	var steps []string
	if _, err := Set(ctx, Request{Target: tgt, Key: "NEW", Value: secret.New("S3CRET"), Progress: func(s string) { steps = append(steps, s) }}); err != nil {
		t.Fatal(err)
	}
	if len(steps) != 3 || strings.Contains(strings.Join(steps, " "), "S3CRET") {
		t.Errorf("progress = %q", steps)
	}
	keys, err := List(ctx, tgt)
	if err != nil || len(keys) != 3 || keys[2].Name != "NEW" {
		t.Errorf("List = %+v, %v", keys, err)
	}
}

// TestSetRefusesExpiredContext: a deadline that passed before the write
// leaves the file and the backup directory untouched.
func TestSetRefusesExpiredContext(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.env")
	writeFile(t, path, "KEY=old\n", 0o600)
	tgt, err := target.Parse(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = Set(ctx, Request{Target: tgt, Key: "KEY", Value: secret.New("new")})
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("Set with an expired context: err = %v, want context.Canceled", err)
	}
	if got := readFile(t, path); got != "KEY=old\n" {
		t.Errorf("file written after the deadline: %q", got)
	}
	if bak, _ := filepath.Glob(path + ".bak-keymaker-*"); len(bak) != 0 {
		t.Errorf("backup written after the deadline: %v", bak)
	}
}

// TestStopCauseWording pins the user-visible difference between a timeout and
// a cancel: the same Set call says "gave up after --timeout" only when a
// deadline is what stopped it.
func TestStopCauseWording(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.env")
	writeFile(t, path, "KEY=old\n", 0o600)
	tgt, err := target.Parse(path)
	if err != nil {
		t.Fatal(err)
	}

	deadline, cancelDeadline := context.WithCancelCause(context.Background())
	cancelDeadline(context.DeadlineExceeded)
	defer cancelDeadline(nil)
	_, err = Set(deadline, Request{Target: tgt, Key: "KEY", Value: secret.New("new")})
	if err == nil || !strings.Contains(err.Error(), "gave up after --timeout") || strings.Contains(err.Error(), "stopped:") {
		t.Errorf("deadline error = %v, want the --timeout wording", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = Set(ctx, Request{Target: tgt, Key: "KEY", Value: secret.New("new")})
	if err == nil || !strings.Contains(err.Error(), "stopped:") || strings.Contains(err.Error(), "gave up after --timeout") {
		t.Errorf("cancel error = %v, want the stopped wording", err)
	}
}

func TestClaimCleanupKeepsAnotherFirstWritersFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	claimed, cleanup, err := claimFile(path)
	if err != nil || !claimed {
		t.Fatalf("claimFile = %v, %v", claimed, err)
	}
	// Another first writer claims the freed inode after the claim's flock is
	// released and writes its key in place.
	if err := os.WriteFile(path, []byte("OTHER=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cleanupClaim(path, cleanup)
	if got := readFile(t, path); got != "OTHER=1\n" {
		t.Fatalf("cleanup removed another writer's key: file = %q", got)
	}

	empty := filepath.Join(dir, ".empty.env")
	claimed, cleanup, err = claimFile(empty)
	if err != nil || !claimed {
		t.Fatalf("claimFile = %v, %v", claimed, err)
	}
	cleanupClaim(empty, cleanup)
	if _, err := os.Stat(empty); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("an untouched claimed file was left behind: %v", err)
	}
}

func TestSetCreatesMissingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	tgt, _ := target.Parse(path)
	ctx := context.Background()

	res, err := Set(ctx, Request{Target: tgt, Key: "KEY", Value: secret.New("v")})
	if err == nil {
		t.Fatal("a missing file was created without CreateFile")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("err = %v, want not-exist", err)
	}

	res, err = Set(ctx, Request{Target: tgt, Key: "KEY", Value: secret.New("v"), CreateFile: true})
	if err != nil {
		t.Fatal(err)
	}
	if !res.NewFile || res.Action != Created || res.Backup != "" {
		t.Errorf("Result = %+v, want a new file with no backup", res)
	}
	if got := readFile(t, path); got != "KEY=v\n" {
		t.Errorf("file = %q", got)
	}
	checkMode := func(want os.FileMode) {
		t.Helper()
		if runtime.GOOS == "windows" {
			return
		}
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("mode = %o, want %o", fi.Mode().Perm(), want)
		}
	}
	checkMode(0o600)

	res, err = Set(ctx, Request{Target: tgt, Key: "KEY", Value: secret.New("v"), CreateFile: true, Policy: CreateOnly})
	if !errors.Is(err, confedit.ErrKeyExists) {
		t.Errorf("second create = %+v, %v", res, err)
	}
}
