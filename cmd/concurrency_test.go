package cmd_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spf13/keymaker/cmd"
)

func TestSignalContextIdempotentAndNoGoroutineLeak(t *testing.T) {
	runtime.GC()
	before := runtime.NumGoroutine()

	for range 30 {
		parent, cancelParent := context.WithCancel(context.Background())
		ctx, stop := cmd.SignalContext(parent)
		cancelParent()
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
			t.Fatal("SignalContext did not cancel with parent")
		}
		// Calling stop multiple times must never panic.
		stop()
		stop()
	}

	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > before+4 {
		t.Errorf("SignalContext leaked goroutines: before=%d after=%d", before, after)
	}
}

func TestConcurrentCmdRun(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.env")
	var initial strings.Builder
	for i := range 8 {
		fmt.Fprintf(&initial, "K_%d=old\n", i)
	}
	if err := os.WriteFile(path, []byte(initial.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := range 8 {
		key := fmt.Sprintf("K_%d", i)
		secretVal := fmt.Sprintf("S3NT1NEL-CONCURRENT-%d", i)
		wg.Go(func() {
			var out, errs bytes.Buffer
			code := cmd.Run(context.Background(),
				[]string{"set", key, "-f", path, "--from", "-", "--json"},
				bytes.NewBufferString(secretVal+"\n"), &out, &errs)
			if code != cmd.ExitOK {
				t.Errorf("update %s exit=%d stderr=%q", key, code, errs.String())
				return
			}
			if strings.Contains(out.String(), secretVal) || strings.Contains(errs.String(), secretVal) {
				t.Errorf("update %s leaked secret", key)
			}
			var res map[string]any
			if err := json.Unmarshal(out.Bytes(), &res); err != nil || res["action"] != "updated" {
				t.Errorf("update %s bad json %q (%v)", key, out.String(), err)
			}
		})
	}
	for range 4 {
		wg.Go(func() {
			for range 10 {
				var out, errs bytes.Buffer
				code := cmd.Run(context.Background(), []string{"list", "-f", path, "--json"}, bytes.NewReader(nil), &out, &errs)
				if code != cmd.ExitOK || !json.Valid(out.Bytes()) {
					t.Errorf("concurrent list exit=%d out=%q err=%q", code, out.String(), errs.String())
					return
				}
			}
		})
	}
	wg.Wait()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 8 {
		want := fmt.Sprintf("K_%d=S3NT1NEL-CONCURRENT-%d\n", i, i)
		if !strings.Contains(string(data), want) {
			t.Errorf("missing %q in final file:\n%s", want, data)
		}
	}
}

func TestNegativeTimeoutAndLimitRejected(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.env")
	if err := os.WriteFile(path, []byte("KEY=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, stderr, code := runCode(t, nil, "list", "-f", path, "--timeout", "-1s")
	if code != cmd.ExitUsage || !strings.Contains(stderr, "non-negative") {
		t.Errorf("negative --timeout: exit=%d stderr=%q", code, stderr)
	}
	_, stderr, code = runCode(t, nil, "backups", "-f", path, "--limit", "-5")
	if code != cmd.ExitUsage || !strings.Contains(stderr, "non-negative") {
		t.Errorf("negative --limit: exit=%d stderr=%q", code, stderr)
	}
}

// TestCrossProcessConcurrentRotations launches 6 real child CLI processes
// concurrently rotating 6 distinct keys in the same local file and verifies
// cross-process flock serialization preserves every single update without
// leaving any sidecar lock or temp files behind.
func TestCrossProcessConcurrentRotations(t *testing.T) {
	if runtime.GOOS == "windows" {
		return
	}
	const procs = 6
	dir := t.TempDir()
	path := filepath.Join(dir, "shared.env")
	var initial strings.Builder
	for i := range procs {
		fmt.Fprintf(&initial, "P_%d=old_%d\n", i, i)
	}
	if err := os.WriteFile(path, []byte(initial.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := range procs {
		key := fmt.Sprintf("P_%d", i)
		val := fmt.Sprintf("PROC-ROTATED-%d", i)
		wg.Go(func() {
			child := exec.Command(os.Args[0])
			child.Env = append(os.Environ(),
				envRole+"="+roleCLI,
				envCLIArgs+"=set "+key+" -f "+path+" --from - --json",
			)
			child.Stdin = strings.NewReader(val + "\n")
			out, err := child.CombinedOutput()
			if err != nil {
				t.Errorf("child %s failed: %v\noutput: %s", key, err, out)
				return
			}
			if strings.Contains(string(out), val) {
				t.Errorf("child %s leaked secret in output: %s", key, out)
			}
		})
	}
	wg.Wait()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := range procs {
		want := fmt.Sprintf("P_%d=PROC-ROTATED-%d\n", i, i)
		if !strings.Contains(string(data), want) {
			t.Errorf("cross-process lost update for P_%d; file:\n%s", i, data)
		}
	}
	// Verify zero sidecar lock or temp files remain.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		name := e.Name()
		if name != "shared.env" && !strings.HasPrefix(name, "shared.env.bak-keymaker-") {
			t.Errorf("unexpected leftover file: %s", name)
		}
	}
}

// TestCrossProcessFirstCreation launches several real CLI processes against
// a file that does not exist yet. The exclusive first create plus the flock
// on the new inode must keep every key: a lost update here would mean two
// writers each built a file with only their own key.
func TestCrossProcessFirstCreation(t *testing.T) {
	if runtime.GOOS == "windows" {
		return
	}
	// Distinct names: near-identical keys would (correctly) trip the typo
	// guard while the file is still missing.
	keys := []string{"ALPHA", "BRAVO", "CHARLIE", "DELTA", "ECHO", "FOXTROT"}
	dir := t.TempDir()
	path := filepath.Join(dir, "brand-new.env")

	var wg sync.WaitGroup
	for i, key := range keys {
		val := fmt.Sprintf("PROC-CREATED-%d", i)
		wg.Go(func() {
			child := exec.Command(os.Args[0])
			child.Env = append(os.Environ(),
				envRole+"="+roleCLI,
				envCLIArgs+"=set "+key+" -f "+path+" --from - --json",
			)
			child.Stdin = strings.NewReader(val + "\n")
			out, err := child.CombinedOutput()
			if err != nil {
				t.Errorf("child %s failed: %v\noutput: %s", key, err, out)
				return
			}
			if strings.Contains(string(out), val) {
				t.Errorf("child %s leaked secret in output: %s", key, out)
			}
		})
	}
	wg.Wait()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i, key := range keys {
		want := fmt.Sprintf("%s=PROC-CREATED-%d\n", key, i)
		if !strings.Contains(string(data), want) {
			t.Errorf("first creation lost update for %s; file:\n%s", key, data)
		}
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("mode = %o, want 0600", fi.Mode().Perm())
		}
	}
}
