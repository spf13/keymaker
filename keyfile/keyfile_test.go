package keyfile

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/rotkey/secret"
	"github.com/spf13/rotkey/target"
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
	if !res.Changed || res.Backup == "" || res.File != path {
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
	if !strings.HasPrefix(filepath.Base(res.Backup), "app.env.bak-rotkey-") {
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
	if !res.Preview || !res.Changed {
		t.Fatalf("Result = %+v", res)
	}
	if res.Backup != "" {
		t.Errorf("preview reported a backup path %q; nothing is written", res.Backup)
	}
	if got := readFile(t, path); got != "KEY=old\n" {
		t.Errorf("preview wrote the file: %q", got)
	}
	if matches, _ := filepath.Glob(path + ".bak-rotkey-*"); len(matches) != 0 {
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
	if res.Changed || res.Backup != "" {
		t.Errorf("unchanged value produced %+v", res)
	}
}

func TestSetAdd(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.env")
	writeFile(t, path, "OTHER=1\n", 0o600)
	tgt, _ := target.Parse(path)
	if _, err := Set(context.Background(), Request{Target: tgt, Key: "KEY", Value: secret.New("v")}); err == nil {
		t.Fatal("missing key without --add succeeded")
	}
	res, err := Set(context.Background(), Request{Target: tgt, Key: "KEY", Value: secret.New("v"), Add: true})
	if err != nil || !res.Changed {
		t.Fatalf("Result = %+v, err = %v", res, err)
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
