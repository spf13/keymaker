package keyfile

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/keymaker/secret"
	"github.com/spf13/keymaker/target"
)

func FuzzCorruptKeyfileSetCheckList(f *testing.F) {
	f.Add([]byte("KEY=old\nOTHER=1\n"), "KEY", "S3NT1NEL-rotated", false)
	f.Add([]byte("KEY=\"old\" # note\r\n"), "KEY", "S3NT1NEL space", false)
	f.Add([]byte("Environment=KEY=old\n"), "KEY", "S3NT1NEL %h space", false)
	f.Add([]byte("OTHER=1\n"), "NEW_KEY", "S3NT1NEL-created", true)
	f.Add([]byte("KEY=old\x00corrupt\n"), "KEY", "S3NT1NEL-new", false)
	f.Add([]byte("KEY=\"truncated"), "KEY", "S3NT1NEL-new", false)
	f.Add([]byte("KEY=1\nKEY=2\n"), "KEY", "S3NT1NEL-new", false)
	f.Add([]byte(""), "KEY", "S3NT1NEL-empty", true)

	f.Fuzz(func(t *testing.T, content []byte, key, val string, create bool) {
		if len(content) > 64<<10 || len(val) > 4<<10 {
			return
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "app.env")
		if err := os.WriteFile(path, content, 0o644); err != nil {
			t.Fatal(err)
		}
		tgt, err := target.Parse(path)
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()

		// Wrap a unique marker around val when testing non-empty values so
		// leak detection has zero false positives.
		secretStr := val
		if len(val) >= 6 {
			secretStr = "S3C-" + val + "-END"
		}
		v := secret.New(secretStr)
		defer v.Zero()

		checkLeak := func(op string, err error) {
			if err != nil && len(val) >= 6 && !strings.Contains(key, secretStr) && !strings.Contains(path, secretStr) {
				if strings.Contains(err.Error(), secretStr) {
					t.Fatalf("%s error leaked secret: %q", op, err)
				}
			}
		}

		_, err = List(ctx, tgt)
		checkLeak("List", err)

		_, err = Check(ctx, tgt, key)
		checkLeak("Check", err)

		// Preview must never modify the file or write backups.
		_, err = Set(ctx, Request{Target: tgt, Key: key, Value: v, Policy: fuzzPolicy(create), Preview: true})
		checkLeak("Set(preview)", err)
		if afterPreview, rerr := os.ReadFile(path); rerr != nil || !bytes.Equal(afterPreview, content) {
			t.Fatalf("Preview mutated file: err=%v", rerr)
		}

		// Real Set.
		res, err := Set(ctx, Request{Target: tgt, Key: key, Value: v, Policy: fuzzPolicy(create)})
		checkLeak("Set", err)
		if err != nil {
			return
		}
		if res.Changed() {
			if runtime.GOOS != "windows" {
				fi, serr := os.Stat(path)
				if serr != nil {
					t.Fatal(serr)
				}
				if fi.Mode().Perm() != 0o600 {
					t.Fatalf("file mode after Set = %o, want 0600", fi.Mode().Perm())
				}
			}
			if res.Backup == "" {
				t.Fatal("changed Set produced empty backup path")
			}
			bak, berr := os.ReadFile(res.Backup)
			if berr != nil {
				t.Fatalf("reading backup %s: %v", res.Backup, berr)
			}
			if !bytes.Equal(bak, content) {
				t.Fatalf("backup bytes differ from original")
			}
			if runtime.GOOS != "windows" {
				bfi, serr := os.Stat(res.Backup)
				if serr != nil {
					t.Fatal(serr)
				}
				if bfi.Mode().Perm() != 0o600 {
					t.Fatalf("backup mode = %o, want 0600", bfi.Mode().Perm())
				}
			}
		}

		chk, err := Check(ctx, tgt, key)
		if err != nil {
			t.Fatalf("Check after successful Set failed: %v", err)
		}
		if !chk.Present || chk.NonEmpty != (secretStr != "") {
			t.Fatalf("Check after Set = %+v (secret empty=%v)", chk, secretStr == "")
		}
	})
}

// fuzzPolicy maps the fuzzer's bool to the two policies it exercises.
func fuzzPolicy(create bool) Policy {
	if create {
		return CreateOnly
	}
	return Upsert
}
