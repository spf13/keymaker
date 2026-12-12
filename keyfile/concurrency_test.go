package keyfile

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/keymaker/confedit"
	"github.com/spf13/keymaker/secret"
	"github.com/spf13/keymaker/target"
)

// TestConcurrentDistinctKeyRotations hammers one local file with 16 concurrent
// rotators (each rotating its own key 10 times) plus 4 concurrent readers
// calling Check and List. Verifies zero races, zero lost updates, atomic
// backups, mode 0600, zero temp files left, and zero leaked locks.
func TestConcurrentDistinctKeyRotations(t *testing.T) {
	const (
		numKeys = 16
		rounds  = 10
	)
	dir := t.TempDir()
	path := filepath.Join(dir, "app.env")
	var initial strings.Builder
	for i := range numKeys {
		fmt.Fprintf(&initial, "KEY_%02d=init_%02d\n", i, i)
	}
	writeFile(t, path, initial.String(), 0o644)

	tgt, err := target.Parse(path)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	var stopReaders atomic.Bool
	var wg sync.WaitGroup
	var readErrs atomic.Int64

	// Concurrent readers constantly calling Check and List during rotations.
	for r := range 4 {
		keyName := fmt.Sprintf("KEY_%02d", r)
		wg.Go(func() {
			for !stopReaders.Load() {
				res, err := Check(ctx, tgt, keyName)
				if err != nil || !res.Present || !res.NonEmpty {
					readErrs.Add(1)
					t.Errorf("concurrent Check(%s) = %+v, %v", keyName, res, err)
					return
				}
				keys, err := List(ctx, tgt)
				if err != nil || len(keys) != numKeys {
					readErrs.Add(1)
					t.Errorf("concurrent List = len %d, err %v", len(keys), err)
					return
				}
			}
		})
	}

	var rotWG sync.WaitGroup
	for k := range numKeys {
		keyName := fmt.Sprintf("KEY_%02d", k)
		rotWG.Go(func() {
			for r := range rounds {
				val := fmt.Sprintf("val_%02d_round_%02d", k, r)
				res, err := Set(ctx, Request{
					Target: tgt,
					Key:    keyName,
					Value:  secret.New(val),
				})
				if err != nil {
					t.Errorf("Set(%s, r=%d) failed: %v", keyName, r, err)
					return
				}
				if !res.Changed() || res.Backup == "" {
					t.Errorf("Set(%s, r=%d) unexpected result: %+v", keyName, r, res)
					return
				}
			}
		})
	}
	rotWG.Wait()
	stopReaders.Store(true)
	wg.Wait()

	if readErrs.Load() > 0 {
		t.Fatalf("concurrent readers saw %d errors", readErrs.Load())
	}

	// Verify ZERO lost updates: every key must have its final round's value.
	finalBytes := readFile(t, path)
	for k := range numKeys {
		wantLine := fmt.Sprintf("KEY_%02d=val_%02d_round_%02d", k, k, rounds-1)
		if !strings.Contains(finalBytes, wantLine+"\n") {
			t.Errorf("lost update for KEY_%02d: missing %q in:\n%s", k, wantLine, finalBytes)
		}
	}
	checkPerm(t, path, 0o600)

	// Verify every backup is complete, parseable, and mode 0600.
	backups, err := tgt.Backups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(backups) != numKeys*rounds {
		t.Errorf("backups count = %d, want %d", len(backups), numKeys*rounds)
	}
	for _, b := range backups {
		checkPerm(t, b, 0o600)
		data, err := os.ReadFile(b)
		if err != nil {
			t.Fatalf("read backup %s: %v", b, err)
		}
		doc, err := confedit.Parse(data)
		if err != nil {
			t.Fatalf("corrupt backup %s: %v", b, err)
		}
		keys, err := doc.Keys()
		if err != nil || len(keys) != numKeys {
			t.Fatalf("backup %s keys = %d, err = %v", b, len(keys), err)
		}
	}

	assertNoTempFiles(t, dir)
	if n := localLocks.activeCount(); n != 0 {
		t.Errorf("leaked lock entries: %d", n)
	}
}

// TestConcurrentSymlinkAndDirectPathRotations verifies that concurrent
// rotations through a symlink and through the real target path serialize on
// the same canonical lock and lose zero updates.
func TestConcurrentSymlinkAndDirectPathRotations(t *testing.T) {
	if runtime.GOOS == "windows" {
		return
	}
	dir := t.TempDir()
	realPath := filepath.Join(dir, "real.env")
	linkPath := filepath.Join(dir, "link.env")
	writeFile(t, realPath, "KEY_A=0\nKEY_B=0\n", 0o644)
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Fatal(err)
	}
	realTgt, _ := target.Parse(realPath)
	linkTgt, _ := target.Parse(linkPath)

	const rounds = 20
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := 1; i <= rounds; i++ {
			if _, err := Set(context.Background(), Request{
				Target: realTgt, Key: "KEY_A", Value: secret.New(fmt.Sprintf("a-%d", i)),
			}); err != nil {
				t.Errorf("real Set %d: %v", i, err)
			}
		}
	})
	wg.Go(func() {
		for i := 1; i <= rounds; i++ {
			if _, err := Set(context.Background(), Request{
				Target: linkTgt, Key: "KEY_B", Value: secret.New(fmt.Sprintf("b-%d", i)),
			}); err != nil {
				t.Errorf("link Set %d: %v", i, err)
			}
		}
	})
	wg.Wait()

	got := readFile(t, realPath)
	want := fmt.Sprintf("KEY_A=a-%d\nKEY_B=b-%d\n", rounds, rounds)
	if got != want {
		t.Fatalf("final file = %q, want %q", got, want)
	}
	if lfi, err := os.Lstat(linkPath); err != nil || lfi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink was broken: %v, %v", lfi, err)
	}
	assertNoTempFiles(t, dir)
	if n := localLocks.activeCount(); n != 0 {
		t.Errorf("leaked lock entries: %d", n)
	}
}

// TestConcurrentTimeoutsAndFDLeakCheck stresses concurrent rotations, previews,
// and short deadlines while asserting zero goroutine leaks, zero FD leaks, and
// zero lock-table leaks.
func TestConcurrentTimeoutsAndFDLeakCheck(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.env")
	writeFile(t, path, "SHARED=init\n", 0o600)
	tgt, _ := target.Parse(path)

	runtime.GC()
	baseGoroutines := runtime.NumGoroutine()
	baseFDs := openFDCount(t)

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 25 {
				var ctx context.Context
				var cancel context.CancelFunc
				switch i % 4 {
				case 0:
					ctx, cancel = context.WithTimeout(context.Background(), 2*time.Millisecond)
				case 1:
					ctx, cancel = context.WithCancel(context.Background())
					cancel()
				default:
					ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
				}
				val := secret.New(fmt.Sprintf("g%d-i%d-secret", g, i))
				_, err := Set(ctx, Request{
					Target:  tgt,
					Key:     "SHARED",
					Value:   val,
					Preview: i%5 == 0,
				})
				cancel()
				val.Zero()
				if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("unexpected Set error: %v", err)
				}
				_, err = Check(context.Background(), tgt, "SHARED")
				if err != nil {
					t.Errorf("Check error: %v", err)
				}
			}
		})
	}
	wg.Wait()

	// File must still be valid and parseable.
	keys, err := List(context.Background(), tgt)
	if err != nil || len(keys) != 1 || keys[0].Name != "SHARED" || keys[0].Empty {
		t.Fatalf("List after stress = %+v, %v", keys, err)
	}
	checkPerm(t, path, 0o600)
	assertNoTempFiles(t, dir)
	if n := localLocks.activeCount(); n != 0 {
		t.Errorf("leaked lock entries: %d", n)
	}

	// Verify no goroutine or FD leak.
	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	if afterG := runtime.NumGoroutine(); afterG > baseGoroutines+4 {
		t.Errorf("goroutine leak suspected: before=%d after=%d", baseGoroutines, afterG)
	}
	if baseFDs > 0 {
		if afterFDs := openFDCount(t); afterFDs > baseFDs+2 {
			t.Errorf("file descriptor leak suspected: before=%d after=%d", baseFDs, afterFDs)
		}
	}
}

func assertNoTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".keymaker-") {
			t.Errorf("leftover temp file: %s", e.Name())
		}
	}
}

func openFDCount(t *testing.T) int {
	t.Helper()
	if runtime.GOOS != "linux" {
		return -1
	}
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	return len(entries)
}
