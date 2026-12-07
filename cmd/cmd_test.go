package cmd_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/rotkey/cmd"
)

// sentinel is a stand-in secret. Every test that runs a command path asserts
// it never shows up in output, in JSON, or in a child process's arguments.
const sentinel = "S3NT1NEL-1a2b3c-value"

type harness struct {
	local  string // holds local target files
	remote string // stands in for the remote host's filesystem
	shims  string // holds the fake ssh/op/clipboard tools
	log    string // shim invocation log (JSON lines)
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	h := &harness{
		local:  filepath.Join(dir, "local"),
		remote: filepath.Join(dir, "remote"),
		shims:  filepath.Join(dir, "shims"),
		log:    filepath.Join(dir, "shimlog.jsonl"),
	}
	for _, d := range []string{h.local, h.remote, h.shims} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ssh", "op", "pbcopy", "wl-copy", "xclip", "clip"} {
		dst := filepath.Join(h.shims, name)
		if runtime.GOOS == "windows" {
			dst += ".exe"
		}
		if err := os.WriteFile(dst, data, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv(envRole, roleShim)
	t.Setenv(envShimLog, h.log)
	t.Setenv(envRemoteDir, h.remote)
	t.Setenv("PATH", h.shims+string(os.PathListSeparator)+os.Getenv("PATH"))
	return h
}

func (h *harness) calls(t *testing.T) []shimCall {
	t.Helper()
	data, err := os.ReadFile(h.log)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	var calls []shimCall
	dec := json.NewDecoder(bytes.NewReader(data))
	for dec.More() {
		var c shimCall
		if err := dec.Decode(&c); err != nil {
			t.Fatal(err)
		}
		calls = append(calls, c)
	}
	return calls
}

// runCLI runs the real command tree in-process.
func runCLI(t *testing.T, stdin *bytes.Buffer, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	root := cmd.NewRootCmd()
	var out, errs bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errs)
	if stdin != nil {
		root.SetIn(stdin)
	}
	root.SetArgs(args)
	err = root.ExecuteContext(context.Background())
	return out.String(), errs.String(), err
}

func (h *harness) localFile(t *testing.T, name, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(h.local, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func (h *harness) remoteFile(t *testing.T, name, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(h.remote, filepath.FromSlash(strings.TrimPrefix(name, "/")))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

// checkPerm asserts POSIX permission bits; skipped on Windows, which only has
// a read-only bit and reports every writable file as 0666.
func checkPerm(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != want {
		t.Errorf("mode of %s = %o, want %o", path, fi.Mode().Perm(), want)
	}
}

func opFixture(t *testing.T, dir string) string {
	t.Helper()
	item := filepath.Join(dir, "op-item.json")
	itemJSON := `{"id":"abc123","title":"API creds","category":"LOGIN",
	  "fields":[{"id":"apikey","label":"API Key","type":"CONCEALED","value":"old-secret"}],
	  "sections":[]}`
	if err := os.WriteFile(item, []byte(itemJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(envOpItem, item)
	return item
}

func TestSetStdinLocal(t *testing.T) {
	h := newHarness(t)
	path := h.localFile(t, "app.env", "KEY=old\n", 0o644)

	stdout, stderr, err := runCLI(t, bytes.NewBufferString(sentinel+"\n"), "set", path, "KEY", "--stdin")
	if err != nil {
		t.Fatalf("set failed: %v\nstderr: %s", err, stderr)
	}
	data, _ := os.ReadFile(path)
	if string(data) != "KEY="+sentinel+"\n" {
		t.Errorf("file = %q", data)
	}
	if !strings.Contains(stdout, "changed: true") || !strings.Contains(stdout, "backup:") {
		t.Errorf("stdout = %q", stdout)
	}
	for _, out := range []string{stdout, stderr} {
		if strings.Contains(out, sentinel) {
			t.Errorf("output leaked the value: %q", out)
		}
	}
	assertNoSentinelInArgv(t, h)
}

// TestSentinelNeverPrinted walks every command path and asserts the value
// stays out of stdout, stderr and --json output.
func TestSentinelNeverPrinted(t *testing.T) {
	t.Run("stdin local", func(t *testing.T) {
		h := newHarness(t)
		path := h.localFile(t, "app.env", "KEY=old\n", 0o600)
		stdout, stderr, err := runCLI(t, bytes.NewBufferString(sentinel+"\n"), "set", path, "KEY", "--stdin")
		if err != nil {
			t.Fatal(err)
		}
		assertClean(t, sentinel, stdout, stderr)
	})

	t.Run("stdin json", func(t *testing.T) {
		h := newHarness(t)
		path := h.localFile(t, "app.env", "KEY=old\n", 0o600)
		stdout, stderr, err := runCLI(t, bytes.NewBufferString(sentinel+"\n"), "set", path, "KEY", "--stdin", "--json")
		if err != nil {
			t.Fatal(err)
		}
		assertClean(t, sentinel, stdout, stderr)
		var res map[string]any
		if err := json.Unmarshal([]byte(stdout), &res); err != nil {
			t.Fatalf("stdout is not JSON: %q", stdout)
		}
		if res["changed"] != true || res["key"] != "KEY" {
			t.Errorf("json = %v", res)
		}
	})

	t.Run("stdin preview json", func(t *testing.T) {
		h := newHarness(t)
		path := h.localFile(t, "app.env", "KEY=old\n", 0o600)
		stdout, stderr, err := runCLI(t, bytes.NewBufferString(sentinel+"\n"), "set", path, "KEY", "--stdin", "--json", "--dry-run")
		if err != nil {
			t.Fatal(err)
		}
		assertClean(t, sentinel, stdout, stderr)
		var res map[string]any
		if err := json.Unmarshal([]byte(stdout), &res); err != nil {
			t.Fatalf("stdout is not JSON: %q", stdout)
		}
		if res["preview"] != true {
			t.Errorf("json = %v", res)
		}
		if data, _ := os.ReadFile(path); string(data) != "KEY=old\n" {
			t.Errorf("preview wrote the file: %q", data)
		}
	})

	t.Run("stdin over ssh", func(t *testing.T) {
		h := newHarness(t)
		h.remoteFile(t, "/srv/app.env", "KEY=old\n", 0o644)
		stdout, stderr, err := runCLI(t, bytes.NewBufferString(sentinel+"\n"), "set", "fakehost:/srv/app.env", "KEY", "--stdin")
		if err != nil {
			t.Fatalf("set failed: %v\nstderr: %s", err, stderr)
		}
		data, _ := os.ReadFile(filepath.Join(h.remote, "srv", "app.env"))
		if string(data) != "KEY="+sentinel+"\n" {
			t.Errorf("remote file = %q", data)
		}
		assertClean(t, sentinel, stdout, stderr)
		assertNoSentinelInArgv(t, h)
	})

	t.Run("from op", func(t *testing.T) {
		h := newHarness(t)
		opFixture(t, t.TempDir())
		t.Setenv(envOpValue, sentinel)
		path := h.localFile(t, "app.env", "KEY=old\n", 0o600)
		stdout, stderr, err := runCLI(t, nil, "set", path, "KEY", "--from-op", "op://Personal/api/apikey")
		if err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(path)
		if string(data) != "KEY="+sentinel+"\n" {
			t.Errorf("file = %q", data)
		}
		assertClean(t, sentinel, stdout, stderr)
		assertNoSentinelInArgv(t, h)
	})

	t.Run("generate with clip and save-op", func(t *testing.T) {
		h := newHarness(t)
		dir := t.TempDir()
		opFixture(t, dir)
		clipOut := filepath.Join(dir, "clip.txt")
		editOut := filepath.Join(dir, "op-edit.json")
		t.Setenv(envClipOut, clipOut)
		t.Setenv(envOpEditOut, editOut)

		path := h.localFile(t, "app.env", "KEY=old\n", 0o600)
		stdout, stderr, err := runCLI(t, nil, "set", path, "KEY",
			"--generate", "hex:32", "--clip", "--save-op", "op://Personal/api/apikey", "--json")
		if err != nil {
			t.Fatalf("set failed: %v\nstderr: %s", err, stderr)
		}
		data, _ := os.ReadFile(path)
		value := strings.TrimSuffix(string(data), "\n")
		value = strings.TrimPrefix(value, "KEY=")
		if len(value) != 64 || strings.ContainsFunc(value, func(r rune) bool { return !strings.ContainsRune("0123456789abcdef", r) }) {
			t.Errorf("generated value = %q, want 64 hex chars", value)
		}
		assertClean(t, value, stdout, stderr)

		clip, _ := os.ReadFile(clipOut)
		if strings.TrimSpace(string(clip)) != value {
			t.Errorf("clipboard = %q, want the generated value", clip)
		}
		edit, _ := os.ReadFile(editOut)
		var doc map[string]any
		if err := json.Unmarshal(edit, &doc); err != nil {
			t.Fatalf("op item edit stdin is not JSON: %q", edit)
		}
		var fieldVal any
		for _, f := range doc["fields"].([]any) {
			m := f.(map[string]any)
			if m["id"] == "apikey" {
				fieldVal = m["value"]
			}
		}
		if fieldVal != value {
			t.Errorf("1Password field = %v, want the generated value", fieldVal)
		}
		assertNoSentinelInArgv(t, h)
	})

	t.Run("ssh failure scrubs echoed value", func(t *testing.T) {
		h := newHarness(t)
		t.Setenv("ROTKEY_TEST_ECHO_STDERR", "1")
		h.remoteFile(t, "/srv/app.env", "KEY=old\n", 0o600)
		_, _, err := runCLI(t, bytes.NewBufferString(sentinel+"\n"), "set", "fakehost:/srv/app.env", "KEY", "--stdin")
		if err == nil {
			t.Fatal("set succeeded against a failing remote")
		}
		if strings.Contains(err.Error(), sentinel) {
			t.Errorf("error message leaked the echoed value: %q", err)
		}
		if !strings.Contains(err.Error(), "[redacted]") {
			t.Errorf("error message does not show the scrubbed value: %q", err)
		}
		assertNoSentinelInArgv(t, h)
	})

	t.Run("ssh failure scrubs a partial echo", func(t *testing.T) {
		h := newHarness(t)
		t.Setenv("ROTKEY_TEST_ECHO_STDERR", "line")
		h.remoteFile(t, "/srv/app.env", "KEY=old\nOTHER=1\n", 0o600)
		_, _, err := runCLI(t, bytes.NewBufferString(sentinel+"\n"), "set", "fakehost:/srv/app.env", "KEY", "--stdin")
		if err == nil {
			t.Fatal("set succeeded against a failing remote")
		}
		if strings.Contains(err.Error(), sentinel) {
			t.Errorf("error message leaked the partially echoed value: %q", err)
		}
		if !strings.Contains(err.Error(), "[redacted]") {
			t.Errorf("error message does not show the scrubbed value: %q", err)
		}
	})

	t.Run("remote path with spaces and quotes", func(t *testing.T) {
		h := newHarness(t)
		h.remoteFile(t, "/srv/my app's.env", "KEY=old\n", 0o600)
		stdout, stderr, err := runCLI(t, bytes.NewBufferString("v1\n"), "set", "fakehost:/srv/my app's.env", "KEY", "--stdin")
		if err != nil {
			t.Fatalf("set failed: %v\nstderr: %s", err, stderr)
		}
		data, _ := os.ReadFile(filepath.Join(h.remote, "srv", "my app's.env"))
		if string(data) != "KEY=v1\n" {
			t.Errorf("remote file = %q", data)
		}
		if !strings.Contains(stdout, "changed: true") {
			t.Errorf("stdout = %q", stdout)
		}
	})

	t.Run("check", func(t *testing.T) {
		h := newHarness(t)
		path := h.localFile(t, "app.env", "KEY="+sentinel+"\n", 0o600)
		stdout, stderr, err := runCLI(t, nil, "check", path, "KEY", "--json")
		if err != nil {
			t.Fatal(err)
		}
		assertClean(t, sentinel, stdout, stderr)
	})
}

func assertClean(t *testing.T, value, stdout, stderr string) {
	t.Helper()
	for name, out := range map[string]string{"stdout": stdout, "stderr": stderr} {
		if value != "" && strings.Contains(out, value) {
			t.Errorf("%s leaked the value %q: %q", name, value, out)
		}
	}
}

func assertNoSentinelInArgv(t *testing.T, h *harness) {
	t.Helper()
	for _, c := range h.calls(t) {
		for _, arg := range c.Argv {
			if strings.Contains(arg, sentinel) {
				t.Errorf("%s argv leaked the value: %q", c.Kind, c.Argv)
			}
		}
		if runtime.GOOS == "linux" && bytes.Contains(c.Cmdline, []byte(sentinel)) {
			t.Errorf("%s /proc cmdline leaked the value: %q", c.Kind, c.Cmdline)
		}
	}
}

func TestSetRemoteOverSSH(t *testing.T) {
	h := newHarness(t)
	h.remoteFile(t, "/srv/app.env", "KEY=old\nOTHER=1\n", 0o644)

	stdout, _, err := runCLI(t, bytes.NewBufferString("v1\n"), "set", "fakehost:/srv/app.env", "KEY", "--stdin")
	if err != nil {
		t.Fatal(err)
	}
	remotePath := filepath.Join(h.remote, "srv", "app.env")
	data, _ := os.ReadFile(remotePath)
	if string(data) != "KEY=v1\nOTHER=1\n" {
		t.Errorf("remote file = %q", data)
	}
	checkPerm(t, remotePath, 0o600)
	backups, _ := filepath.Glob(remotePath + ".bak-rotkey-*")
	if len(backups) != 1 {
		t.Fatalf("backups = %v", backups)
	}
	bak, _ := os.ReadFile(backups[0])
	if string(bak) != "KEY=old\nOTHER=1\n" {
		t.Errorf("remote backup = %q", bak)
	}
	checkPerm(t, backups[0], 0o600)
	if !strings.Contains(stdout, "changed: true") {
		t.Errorf("stdout = %q", stdout)
	}

	// Second run: a second backup, the first untouched.
	if _, _, err := runCLI(t, bytes.NewBufferString("v2\n"), "set", "fakehost:/srv/app.env", "KEY", "--stdin"); err != nil {
		t.Fatal(err)
	}
	backups, _ = filepath.Glob(remotePath + ".bak-rotkey-*")
	if len(backups) != 2 {
		t.Fatalf("after two runs, backups = %v", backups)
	}
}

func TestCheckRemote(t *testing.T) {
	h := newHarness(t)
	h.remoteFile(t, "/srv/app.env", "KEY=old\n", 0o644)
	if _, _, err := runCLI(t, bytes.NewBufferString("new\n"), "set", "fakehost:/srv/app.env", "KEY", "--stdin"); err != nil {
		t.Fatal(err)
	}
	stdout, _, err := runCLI(t, nil, "check", "fakehost:/srv/app.env", "KEY")
	if err != nil {
		t.Fatal(err)
	}
	wants := []string{"present: true", "non-empty: true", "differs from newest backup: true"}
	if runtime.GOOS != "windows" {
		wants = append(wants, "mode: 0600")
	}
	for _, want := range wants {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout missing %q: %q", want, stdout)
		}
	}
	if _, _, err := runCLI(t, nil, "check", "fakehost:/srv/app.env", "ABSENT"); err == nil {
		t.Error("check of a missing key should exit non-zero")
	}
}

func TestRestartRemote(t *testing.T) {
	h := newHarness(t)
	h.remoteFile(t, "/srv/app.env", "KEY=old\n", 0o600)
	stdout, _, err := runCLI(t, bytes.NewBufferString("new\n"),
		"set", "fakehost:/srv/app.env", "KEY", "--stdin", "--restart", "app.service")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "restart: active") {
		t.Errorf("stdout = %q", stdout)
	}
	restarted := false
	for _, c := range h.calls(t) {
		if c.Kind == "ssh" && strings.Contains(strings.Join(c.Argv, " "), "systemctl restart app.service") {
			restarted = true
		}
	}
	if !restarted {
		t.Error("no ssh call restarted the unit")
	}
}

func TestPromptRefusesWithoutTTY(t *testing.T) {
	h := newHarness(t)
	path := h.localFile(t, "app.env", "KEY=old\n", 0o600)
	// SetIn is a bytes.Buffer, not a *os.File: the prompt must refuse.
	_, _, err := runCLI(t, bytes.NewBufferString("would-be-secret\n"), "set", path, "KEY")
	if err == nil {
		t.Fatal("prompt without a terminal succeeded")
	}
	if !strings.Contains(err.Error(), "terminal") {
		t.Errorf("error = %q, want a terminal refusal", err)
	}
	data, _ := os.ReadFile(path)
	if string(data) != "KEY=old\n" {
		t.Errorf("file was modified: %q", data)
	}
}

func TestDuplicateKeyFails(t *testing.T) {
	h := newHarness(t)
	path := h.localFile(t, "app.env", "KEY=1\nKEY=2\n", 0o600)
	_, _, err := runCLI(t, bytes.NewBufferString("v\n"), "set", path, "KEY", "--stdin")
	if err == nil {
		t.Fatal("duplicate key succeeded")
	}
	if !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("error = %q", err)
	}
	data, _ := os.ReadFile(path)
	if string(data) != "KEY=1\nKEY=2\n" {
		t.Errorf("file was modified: %q", data)
	}
}

func TestKeepModeAndAddFlags(t *testing.T) {
	h := newHarness(t)
	path := h.localFile(t, "app.env", "OTHER=1\n", 0o640)
	if _, _, err := runCLI(t, bytes.NewBufferString("v\n"), "set", path, "KEY", "--stdin"); err == nil {
		t.Fatal("missing key without --add succeeded")
	}
	if _, _, err := runCLI(t, bytes.NewBufferString("v\n"), "set", path, "KEY", "--stdin", "--add", "--keep-mode"); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if string(data) != "OTHER=1\nKEY=v\n" {
		t.Errorf("file = %q", data)
	}
	checkPerm(t, path, 0o640)
}

func TestClipNeedsGenerate(t *testing.T) {
	h := newHarness(t)
	path := h.localFile(t, "app.env", "KEY=old\n", 0o600)
	_, _, err := runCLI(t, bytes.NewBufferString("v\n"), "set", path, "KEY", "--stdin", "--clip")
	if err == nil {
		t.Fatal("--clip with --stdin succeeded")
	}
	if !strings.Contains(err.Error(), "--generate") {
		t.Errorf("error = %q", err)
	}
}

func TestMutuallyExclusiveSources(t *testing.T) {
	h := newHarness(t)
	path := h.localFile(t, "app.env", "KEY=old\n", 0o600)
	if _, _, err := runCLI(t, bytes.NewBufferString("v\n"), "set", path, "KEY", "--stdin", "--generate", "hex:32"); err == nil {
		t.Fatal("--stdin with --generate succeeded")
	}
	if _, _, err := runCLI(t, nil, "set", path, "KEY", "--generate", "hex:32", "--from-op", "op://v/i/f"); err == nil {
		t.Fatal("--generate with --from-op succeeded")
	}
}
