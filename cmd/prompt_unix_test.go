//go:build linux || darwin

// The hidden prompt can only be proven on a real terminal: this test runs
// the actual CLI on a pty, types a sentinel into it, and asserts the
// terminal output never echoes it.
package cmd_test

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
	"golang.org/x/term"
)

// lockedBuffer is a bytes.Buffer that one goroutine fills from a pty while
// the test polls it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *lockedBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *lockedBuffer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

func TestPromptHiddenOnPty(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.env")
	if err := os.WriteFile(path, []byte("KEY=old\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// pty.Start makes the pty the child's controlling terminal, which is
	// what a real prompt runs on.
	child := exec.Command(os.Args[0])
	child.Env = append(os.Environ(), "CI=", // GitHub Actions sets CI=true, which disables prompts

		envRole+"="+roleCLI,
		envCLIArgs+"=keys update KEY -f "+path,
	)
	master, err := pty.Start(child)
	if err != nil {
		t.Fatal(err)
	}

	var out lockedBuffer
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(&out, master)
	}()

	// Wait for the prompt before typing.
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(out.String(), "input hidden") {
		if time.Now().After(deadline) {
			_ = child.Process.Kill()
			t.Fatalf("prompt never appeared; output so far: %q", out.String())
		}
		time.Sleep(10 * time.Millisecond)
	}

	if _, err := io.WriteString(master, sentinel+"\n"); err != nil {
		t.Fatal(err)
	}

	waited := make(chan error, 1)
	go func() { waited <- child.Wait() }()
	select {
	case err := <-waited:
		if err != nil {
			t.Fatalf("set on a pty failed: %v\noutput: %q", err, out.String())
		}
	case <-time.After(10 * time.Second):
		_ = child.Process.Kill()
		t.Fatal("set on a pty hung")
	}
	_ = master.Close()
	<-done

	if got := out.String(); strings.Contains(got, sentinel) {
		t.Errorf("terminal output echoed the value: %q", got)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "KEY="+sentinel+"\n" {
		t.Errorf("file = %q, want the typed value", data)
	}
}

// TestPromptCtrlC: Ctrl+C at the hidden prompt exits 130, restores the
// terminal, and leaves the file alone.
func TestPromptCtrlC(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.env")
	if err := os.WriteFile(path, []byte("KEY=old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Keep the slave side open here so its terminal state can be compared
	// before and after the child runs.
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = master.Close() }()
	defer func() { _ = slave.Close() }()
	before, err := term.GetState(int(slave.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(os.Args[0])
	child.Env = append(os.Environ(), "CI=", // GitHub Actions sets CI=true, which disables prompts
		envRole+"="+roleCLI, envCLIArgs+"=keys update KEY -f "+path)
	child.Stdin, child.Stdout, child.Stderr = slave, slave, slave
	child.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	var out lockedBuffer
	go func() { _, _ = io.Copy(&out, master) }()

	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(out.String(), "input hidden") {
		if time.Now().After(deadline) {
			_ = child.Process.Kill()
			t.Fatalf("prompt never appeared; output so far: %q", out.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Half a secret, then Ctrl+C (the pty's VINTR sends SIGINT).
	if _, err := io.WriteString(master, "partial\x03"); err != nil {
		t.Fatal(err)
	}
	waited := make(chan error, 1)
	go func() { waited <- child.Wait() }()
	select {
	case err := <-waited:
		_ = err
	case <-time.After(10 * time.Second):
		_ = child.Process.Kill()
		t.Fatalf("Ctrl+C did not stop the prompt; output: %q", out.String())
	}
	if code := child.ProcessState.ExitCode(); code != 130 {
		t.Errorf("exit = %d, want 130; output %q", code, out.String())
	}
	if strings.Contains(out.String(), "partial") {
		t.Errorf("terminal echoed input: %q", out.String())
	}
	if data, _ := os.ReadFile(path); string(data) != "KEY=old\n" {
		t.Errorf("file changed: %q", data)
	}
	after, err := term.GetState(int(slave.Fd()))
	if err != nil && runtime.GOOS == "darwin" {
		// darwin revokes the slave once the session leader exits, so its
		// state cannot be read back; the Linux run carries this check.
		t.Logf("terminal state unreadable after exit on darwin: %v", err)
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Error("terminal state not restored after Ctrl+C (echo may be left off)")
	}
}
