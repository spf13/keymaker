package cmd_test

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/spf13/keymaker/cmd"
)

// These tests pin the CLI Style contracts: semantic exit codes, typed
// streams (data on stdout, diagnostics on stderr), JSON errors, color rules
// and help. They run through cmd.Run, the shipped entry point.

type errorEnvelope struct {
	Error struct {
		Code      string `json:"code"`
		ExitCode  int    `json:"exit_code"`
		Message   string `json:"message"`
		Run       string `json:"run"`
		Retryable bool   `json:"retryable"`
	} `json:"error"`
}

func TestExitCodes(t *testing.T) {
	h := newHarness(t)
	env := h.localFile(t, "app.env", "KEY=old\nEMPTY=\n", 0o600)
	dup := h.localFile(t, "dup.env", "KEY=1\nKEY=2\n", 0o600)
	multi := h.localFile(t, "unit.conf", "Environment=\"A=1\" \"B=2\"\n", 0o600)
	h.remoteFile(t, "/srv/app.env", "KEY=old\n", 0o600)
	missing := filepath.Join(h.local, "nope.env")

	tests := []struct {
		name  string
		stdin string
		env   map[string]string
		args  []string
		code  int
		ecode string // error code under --json; "" for success
		retry bool
	}{
		{"bare", "", nil, []string{}, cmd.ExitOK, "", false},
		{"help", "", nil, []string{"set", "--help"}, cmd.ExitOK, "", false},
		{"version", "", nil, []string{"--version"}, cmd.ExitOK, "", false},
		{"update", "v\n", nil, []string{"set", "KEY", "-f", env, "--from", "-"}, cmd.ExitOK, "", false},
		{"unchanged", "v\n", nil, []string{"set", "KEY", "-f", env, "--from", "-"}, cmd.ExitOK, "", false},
		{"preview", "w\n", nil, []string{"set", "KEY", "-f", env, "--from", "-", "--preview"}, cmd.ExitOK, "", false},
		{"describe empty value", "", nil, []string{"describe", "EMPTY", "-f", env}, cmd.ExitOK, "", false},
		{"list", "", nil, []string{"list", "-f", env}, cmd.ExitOK, "", false},
		{"env file", "", map[string]string{"KEYMAKER_FILE": env}, []string{"describe", "KEY"}, cmd.ExitOK, "", false},

		{"unknown command", "", nil, []string{"rotate"}, cmd.ExitUsage, "USAGE", false},
		{"unknown flag", "", nil, []string{"list", "--bogus"}, cmd.ExitUsage, "USAGE", false},
		{"missing KEY", "", nil, []string{"set", "-f", env}, cmd.ExitUsage, "USAGE", false},
		{"two args", "", nil, []string{"set", "KEY", "EXTRA", "-f", env}, cmd.ExitUsage, "USAGE", false},
		{"invalid key", "v\n", nil, []string{"set", "1BAD", "-f", env, "--from", "-"}, cmd.ExitUsage, "USAGE", false},
		{"bad --from", "", nil, []string{"set", "KEY", "-f", env, "--from", "nope"}, cmd.ExitUsage, "USAGE", false},
		{"bad --save", "v\n", nil, []string{"set", "KEY", "-f", env, "--from", "-", "--save", "vault/x"}, cmd.ExitUsage, "USAGE", false},
		{"bad target host", "", nil, []string{"list", "-f", "-oProxy=x:/etc/a"}, cmd.ExitUsage, "USAGE", false},
		{"no terminal", "", nil, []string{"set", "KEY", "-f", env}, cmd.ExitUsage, "INPUT_REQUIRED", false},
		{"--no-input", "", nil, []string{"set", "KEY", "-f", env, "--no-input"}, cmd.ExitUsage, "INPUT_REQUIRED", false},
		{"CI=true", "", map[string]string{"CI": "true"}, []string{"set", "KEY", "-f", env}, cmd.ExitUsage, "INPUT_REQUIRED", false},
		{"empty stdin", "\n", nil, []string{"set", "KEY", "-f", env, "--from", "-"}, cmd.ExitUsage, "EMPTY_VALUE", false},

		{"ssh auth", "", map[string]string{envSSHFail: "auth"}, []string{"list", "-f", "fakehost:/srv/app.env"}, cmd.ExitAuth, "SSH_AUTH", false},

		{"missing file", "", nil, []string{"list", "-f", missing}, cmd.ExitNotFound, "FILE_NOT_FOUND", false},
		{"missing remote file", "", nil, []string{"list", "-f", "fakehost:/srv/nope.env"}, cmd.ExitNotFound, "FILE_NOT_FOUND", false},
		{"update missing key", "v\n", nil, []string{"set", "ABSENT", "-f", env, "--from", "-", "--existing"}, cmd.ExitNotFound, "KEY_NOT_FOUND", false},
		{"describe missing key", "", nil, []string{"describe", "ABSENT", "-f", env}, cmd.ExitNotFound, "KEY_NOT_FOUND", false},

		{"create existing key", "v\n", nil, []string{"set", "KEY", "-f", env, "--from", "-", "--new"}, cmd.ExitConflict, "KEY_EXISTS", false},
		{"duplicate key", "v\n", nil, []string{"set", "KEY", "-f", dup, "--from", "-"}, cmd.ExitConflict, "DUPLICATE_KEY", false},
		{"unsupported line", "", nil, []string{"list", "-f", multi}, cmd.ExitConflict, "UNSUPPORTED_LINE", false},
		{"unencodable value", "it's $HOME\n", nil, []string{"set", "KEY", "-f", env, "--from", "-"}, cmd.ExitConflict, "VALUE_UNENCODABLE", false},

		{"host unreachable", "", map[string]string{envSSHFail: "unreachable"}, []string{"list", "-f", "fakehost:/srv/app.env"}, cmd.ExitFailure, "HOST_UNREACHABLE", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			// Plain run: exit code, and nothing on the wrong stream.
			stdout, stderr, code := runCode(t, bytes.NewBufferString(tt.stdin), tt.args...)
			if code != tt.code {
				t.Fatalf("exit = %d, want %d\nstdout: %s\nstderr: %s", code, tt.code, stdout, stderr)
			}
			if tt.code != 0 {
				if stdout != "" {
					t.Errorf("failure wrote to stdout: %q", stdout)
				}
				if !strings.HasPrefix(stderr, "Error: ") || !strings.Contains(stderr, "\nRun: ") {
					t.Errorf("stderr lacks Error:/Run: lines: %q", stderr)
				}
			}
			if tt.ecode == "" {
				return
			}
			// --json run: stdout empty, one JSON error object on stderr.
			stdout, stderr, code = runCode(t, bytes.NewBufferString(tt.stdin), append(tt.args, "--json")...)
			if code != tt.code {
				t.Fatalf("--json exit = %d, want %d", code, tt.code)
			}
			if stdout != "" {
				t.Errorf("--json failure wrote to stdout: %q", stdout)
			}
			var e errorEnvelope
			if err := json.Unmarshal([]byte(stderr), &e); err != nil {
				t.Fatalf("stderr is not a JSON error: %q", stderr)
			}
			if e.Error.Code != tt.ecode || e.Error.ExitCode != tt.code || e.Error.Retryable != tt.retry {
				t.Errorf("error = %+v, want code %s exit %d retryable %t", e.Error, tt.ecode, tt.code, tt.retry)
			}
			if e.Error.Message == "" || e.Error.Run == "" {
				t.Errorf("error lacks message or next step: %+v", e.Error)
			}
		})
	}
}

func TestPermissionDeniedExit3(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX permissions and a non-root user")
	}
	h := newHarness(t)
	path := h.localFile(t, "app.env", "KEY=old\n", 0o000)
	_, stderr, code := runCode(t, nil, "list", "-f", path, "--json")
	if code != cmd.ExitAuth || !strings.Contains(stderr, "PERMISSION_DENIED") {
		t.Errorf("exit %d stderr %q, want %d PERMISSION_DENIED", code, stderr, cmd.ExitAuth)
	}
}

// TestStreamsAreTyped: on success, stdout holds only the data and stderr
// holds nothing but diagnostics.
func TestStreamsAreTyped(t *testing.T) {
	h := newHarness(t)
	path := h.localFile(t, "app.env", "KEY=old\nB=\n", 0o600)

	t.Run("update text: result on stdout, stderr empty", func(t *testing.T) {
		stdout, stderr, code := runCode(t, bytes.NewBufferString("v1\n"), "set", "KEY", "-f", path, "--from", "-")
		if code != 0 || stderr != "" || !strings.HasPrefix(stdout, "~ KEY") {
			t.Errorf("code %d stdout %q stderr %q", code, stdout, stderr)
		}
	})
	t.Run("preview: plan on stdout, hint on stderr", func(t *testing.T) {
		stdout, stderr, code := runCode(t, bytes.NewBufferString("v2\n"), "set", "KEY", "-f", path, "--from", "-", "--preview")
		if code != 0 || !strings.Contains(stdout, "+ backup") || strings.Contains(stdout, "Preview only") || !strings.Contains(stderr, "Preview only") {
			t.Errorf("code %d stdout %q stderr %q", code, stdout, stderr)
		}
	})
	t.Run("--json: one document on stdout, nothing on stderr", func(t *testing.T) {
		for _, args := range [][]string{
			{"set", "KEY", "-f", path, "--from", "-", "--json"},
			{"set", "KEY", "-f", path, "--from", "-", "--json", "--preview"},
			{"describe", "KEY", "-f", path, "--json"},
			{"list", "-f", path, "--json"},
			{"backups", "-f", path, "--json"},
			{"version", "--json"},
			{"help", "list", "--json"},
			{"set", "--help", "--json"},
		} {
			stdout, stderr, code := runCode(t, bytes.NewBufferString("v3\n"), args...)
			if code != 0 || stderr != "" || !json.Valid([]byte(stdout)) {
				t.Errorf("%v: code %d stdout %q stderr %q", args, code, stdout, stderr)
			}
		}
	})
	t.Run("--quiet: nothing at all on success", func(t *testing.T) {
		stdout, stderr, code := runCode(t, bytes.NewBufferString("v4\n"), "set", "KEY", "-f", path, "--from", "-", "-q")
		if code != 0 || stdout != "" || stderr != "" {
			t.Errorf("code %d stdout %q stderr %q", code, stdout, stderr)
		}
	})
	t.Run("--verbose: steps on stderr, wins over -q", func(t *testing.T) {
		stdout, stderr, code := runCode(t, bytes.NewBufferString("v5\n"), "set", "KEY", "-f", path, "--from", "-", "-q", "-v")
		if code != 0 || !strings.Contains(stderr, "writing") || !strings.HasPrefix(stdout, "~ KEY") {
			t.Errorf("code %d stdout %q stderr %q", code, stdout, stderr)
		}
	})
	t.Run("--quiet: data still prints", func(t *testing.T) {
		stdout, stderr, code := runCode(t, nil, "list", "-f", path, "-q")
		if code != 0 || stderr != "" || !strings.HasPrefix(stdout, path+"\tKEY\t1\tset\n") {
			t.Errorf("code %d stdout %q stderr %q", code, stdout, stderr)
		}
	})
	t.Run("piped list: tab-separated records, no header", func(t *testing.T) {
		stdout, _, _ := runCode(t, nil, "list", "-f", path)
		want := path + "\tKEY\t1\tset\n" + path + "\tB\t2\tempty\n"
		if stdout != want {
			t.Errorf("stdout = %q, want %q", stdout, want)
		}
	})
}

// TestEmptyStates: zero results exit 0 with 0 bytes piped, [] under --json,
// and a sentence at a terminal.
func TestEmptyStates(t *testing.T) {
	h := newHarness(t)
	path := h.localFile(t, "empty.env", "# nothing here\n", 0o600)

	// An explicit empty file: piped is 0 bytes; JSON names the file with no
	// keys; a terminal shows its header.
	for _, args := range [][]string{{"list", "-f", path}} {
		stdout, stderr, code := runCode(t, nil, args...)
		if code != 0 || stdout != "" || stderr != "" {
			t.Errorf("%v piped: code %d stdout %q stderr %q", args, code, stdout, stderr)
		}
		stdout, _, code = runCode(t, nil, append(args, "--json")...)
		var files []map[string]any
		if err := json.Unmarshal([]byte(stdout), &files); code != 0 || err != nil || len(files) != 1 || len(files[0]["keys"].([]any)) != 0 {
			t.Errorf("%v --json: code %d stdout %q err %v", args, code, stdout, err)
		}
		var out ttyBuffer
		if code := cmd.Run(t.Context(), args, bytes.NewReader(nil), &out, &bytes.Buffer{}, cmd.WithUserConfigDir(t.TempDir())); code != 0 || !strings.Contains(out.String(), path) {
			t.Errorf("%v tty: code %d stdout %q", args, code, out.String())
		}
	}

	// No backups and no discovered files are the plain empty states.
	stdout, stderr, code := runCode(t, nil, "backups", "-f", path)
	if code != 0 || stdout != "" || stderr != "" {
		t.Errorf("backups piped: code %d stdout %q stderr %q", code, stdout, stderr)
	}
	stdout, _, code = runCode(t, nil, "backups", "-f", path, "--json")
	if code != 0 || strings.TrimSpace(stdout) != "[]" {
		t.Errorf("backups --json: code %d stdout %q", code, stdout)
	}
	var out ttyBuffer
	if code := cmd.Run(t.Context(), []string{"backups", "-f", path}, bytes.NewReader(nil), &out, &bytes.Buffer{}, cmd.WithUserConfigDir(t.TempDir())); code != 0 || !strings.HasPrefix(out.String(), "No backups of ") {
		t.Errorf("backups tty: code %d stdout %q", code, out.String())
	}

	var empty ttyBuffer
	if code := cmd.Run(t.Context(), []string{"list"}, bytes.NewReader(nil), &empty, &bytes.Buffer{}, cmd.WithDir(t.TempDir()), cmd.WithUserConfigDir(t.TempDir())); code != 0 || !strings.HasPrefix(empty.String(), "No secret files found") {
		t.Errorf("list tty empty dir: code %d stdout %q", code, empty.String())
	}
	empty.Reset()
	if code := cmd.Run(t.Context(), []string{"list", "--json"}, bytes.NewReader(nil), &empty, &bytes.Buffer{}, cmd.WithDir(t.TempDir()), cmd.WithUserConfigDir(t.TempDir())); code != 0 || strings.TrimSpace(empty.String()) != "[]" {
		t.Errorf("list --json empty dir: code %d stdout %q", code, empty.String())
	}
}

// ttyBuffer is a bytes.Buffer that claims to be a terminal.
type ttyBuffer struct{ bytes.Buffer }

func (*ttyBuffer) IsTerminal() bool { return true }

func TestColorOnlyOnATerminal(t *testing.T) {
	// Isolate the palette from the ambient shell: NO_COLOR or TERM=dumb
	// exported by the person (or CI) running the tests must not decide
	// whether a terminal gets color.
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")
	h := newHarness(t)
	path := h.localFile(t, "app.env", "KEY=old\n", 0o600)
	run := func(stdout interface {
		Write([]byte) (int, error)
		String() string
	}, extra ...string) string {
		args := append([]string{"describe", "KEY", "-f", path}, extra...)
		if code := cmd.Run(t.Context(), args, bytes.NewReader(nil), stdout, &bytes.Buffer{}, cmd.WithUserConfigDir(t.TempDir())); code != 0 {
			t.Fatalf("exit %d", code)
		}
		return stdout.String()
	}
	if got := run(&bytes.Buffer{}); strings.Contains(got, "\x1b[") {
		t.Errorf("piped output has ANSI: %q", got)
	}
	got := run(&ttyBuffer{})
	if !strings.Contains(got, "\x1b[") {
		t.Errorf("terminal output has no color: %q", got)
	}
	if !strings.Contains(got, "✓") || !strings.Contains(got, "set") {
		t.Errorf("color is the only signal: %q", got)
	}
	if got := run(&ttyBuffer{}, "--no-color"); strings.Contains(got, "\x1b[") {
		t.Errorf("--no-color output has ANSI: %q", got)
	}
	t.Setenv("NO_COLOR", "1")
	if got := run(&ttyBuffer{}); strings.Contains(got, "\x1b[") {
		t.Errorf("NO_COLOR output has ANSI: %q", got)
	}
}

func TestHelp(t *testing.T) {
	t.Run("every command has examples and a docs link", func(t *testing.T) {
		stdout, _, _ := runCode(t, nil, "help", "--json")
		var root struct {
			Commands []json.RawMessage `json:"commands"`
		}
		if err := json.Unmarshal([]byte(stdout), &root); err != nil {
			t.Fatal(err)
		}
		var walk func(raw []byte)
		walk = func(raw []byte) {
			var c struct {
				Path     string            `json:"path"`
				Docs     string            `json:"docs"`
				Examples []json.RawMessage `json:"examples"`
				Commands []json.RawMessage `json:"commands"`
			}
			if err := json.Unmarshal(raw, &c); err != nil {
				t.Fatal(err)
			}
			// completion's shell subcommands come from Cobra itself.
			if !strings.HasPrefix(c.Path, "keymaker completion") && len(c.Examples) < 2 {
				t.Errorf("%s has %d examples, want 2+", c.Path, len(c.Examples))
			}
			if !strings.HasPrefix(c.Docs, "https://") {
				t.Errorf("%s has no docs URL", c.Path)
			}
			for _, sub := range c.Commands {
				walk(sub)
			}
		}
		walk([]byte(stdout))
	})
	t.Run("--help is complete, -h is terse", func(t *testing.T) {
		full, _, _ := runCode(t, nil, "set", "--help")
		terse, _, _ := runCode(t, nil, "set", "-h")
		if !strings.Contains(full, "Docs: https://") || !strings.Contains(full, "The value comes from --from") {
			t.Errorf("--help incomplete: %q", full)
		}
		if strings.Contains(terse, "The value comes from --from") || !strings.Contains(terse, "--help") {
			t.Errorf("-h not terse: %q", terse)
		}
	})
	t.Run("help topic", func(t *testing.T) {
		stdout, _, code := runCode(t, nil, "help", "describe")
		if code != 0 || !strings.Contains(stdout, "describe KEY") {
			t.Errorf("code %d stdout %q", code, stdout)
		}
		_, _, code = runCode(t, nil, "help", "nope")
		if code != cmd.ExitUsage {
			t.Errorf("help nope: exit %d", code)
		}
	})
	t.Run("typo suggests", func(t *testing.T) {
		_, stderr, _ := runCode(t, nil, "lst")
		if !strings.Contains(stderr, "list") {
			t.Errorf("stderr %q", stderr)
		}
		_, stderr, _ = runCode(t, nil, "list", "--jsn")
		if !strings.Contains(stderr, "did you mean --json") {
			t.Errorf("stderr %q", stderr)
		}
		_, stderr, code := runCode(t, nil, "keys", "update", "KEY")
		if code != cmd.ExitUsage || !strings.Contains(stderr, "keymaker set") {
			t.Errorf("legacy command: exit %d stderr %q", code, stderr)
		}
		_, stderr, code = runCode(t, nil, "list", "extra-arg")
		if code != cmd.ExitUsage || !strings.Contains(stderr, "takes no arguments") {
			t.Errorf("extra argument: exit %d stderr %q", code, stderr)
		}
	})
	t.Run("completion", func(t *testing.T) {
		for _, sh := range []string{"bash", "zsh", "fish", "powershell"} {
			stdout, _, code := runCode(t, nil, "completion", sh)
			if code != 0 || len(stdout) < 100 {
				t.Errorf("completion %s: exit %d, %d bytes", sh, code, len(stdout))
			}
		}
	})
	t.Run("dynamic key completion", func(t *testing.T) {
		h := newHarness(t)
		path := h.localFile(t, "app.env", "ALPHA=1\nBETA=2\n", 0o600)
		stdout, _, _ := runCode(t, nil, "__complete", "set", "-f", path, "")
		if !strings.Contains(stdout, "ALPHA") || !strings.Contains(stdout, "BETA") {
			t.Errorf("completion = %q", stdout)
		}
	})
}

// TestPreviewTouchesNothing: --preview with every sink writes no file, no
// backup, no clipboard, and no 1Password field.
func TestPreviewTouchesNothing(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	opFixture(t, dir)
	clipOut := filepath.Join(dir, "clip.txt")
	editOut := filepath.Join(dir, "op-edit.json")
	t.Setenv(envClipOut, clipOut)
	t.Setenv(envOpEditOut, editOut)
	path := h.localFile(t, "app.env", "KEY=old\n", 0o644)

	stdout, stderr, code := runCode(t, bytes.NewBufferString(sentinel+"\n"), "set", "KEY", "-f", path,
		"--from", "-", "--copy", "--save", "op://Personal/api/apikey", "--restart", "app.service", "--preview")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	assertClean(t, sentinel, stdout, stderr)
	wants := []string{"~ KEY", "~ mode", "+ backup", "would be copied", "would save to op://", "~ restart"}
	if runtime.GOOS != "windows" {
		wants = append(wants, "0644 -> 0600")
	}
	for _, want := range wants {
		if !strings.Contains(stdout, want) {
			t.Errorf("preview missing %q: %q", want, stdout)
		}
	}
	if data, _ := os.ReadFile(path); string(data) != "KEY=old\n" {
		t.Errorf("file written: %q", data)
	}
	checkPerm(t, path, 0o644)
	if m, _ := filepath.Glob(path + ".bak-keymaker-*"); len(m) != 0 {
		t.Errorf("backup written: %v", m)
	}
	for _, f := range []string{clipOut, editOut} {
		if _, err := os.Stat(f); err == nil {
			t.Errorf("%s was written during preview", filepath.Base(f))
		}
	}
	for _, c := range h.calls(t) {
		if c.Kind != "op" || c.Argv[0] != "item" || c.Argv[1] != "get" {
			t.Errorf("preview ran %s %v", c.Kind, c.Argv)
		}
	}
}

// TestSinksWaitForPreconditions: a change that would fail (missing key)
// fails before the value reaches the clipboard or 1Password.
func TestSinksWaitForPreconditions(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	opFixture(t, dir)
	clipOut := filepath.Join(dir, "clip.txt")
	editOut := filepath.Join(dir, "op-edit.json")
	t.Setenv(envClipOut, clipOut)
	t.Setenv(envOpEditOut, editOut)
	path := h.localFile(t, "app.env", "OTHER=1\n", 0o600)
	_, _, code := runCode(t, nil, "set", "KEY", "-f", path, "--existing",
		"--from", "random", "--copy", "--save", "op://Personal/api/apikey")
	if code != cmd.ExitNotFound {
		t.Fatalf("exit %d, want %d", code, cmd.ExitNotFound)
	}
	for _, f := range []string{clipOut, editOut} {
		if _, err := os.Stat(f); err == nil {
			t.Errorf("%s was written before the precondition failed", filepath.Base(f))
		}
	}
}

// TestRemoteShortWriteLeavesFileIntact: if the transfer is cut short, the
// size check stops the copy and the live file keeps its old bytes.
func TestRemoteShortWriteLeavesFileIntact(t *testing.T) {
	h := newHarness(t)
	remote := h.remoteFile(t, "/srv/app.env", "KEY=old\nOTHER=1\n", 0o600)
	t.Setenv("KEYMAKER_TEST_ECHO_STDERR", "short")
	_, stderr, code := runCode(t, bytes.NewBufferString(sentinel+"\n"), "set", "KEY", "-f", "fakehost:/srv/app.env", "--from", "-")
	if code != cmd.ExitFailure {
		t.Fatalf("exit %d, want %d: %s", code, cmd.ExitFailure, stderr)
	}
	if data, _ := os.ReadFile(remote); string(data) != "KEY=old\nOTHER=1\n" {
		t.Errorf("live file touched: %q", data)
	}
	if !strings.Contains(stderr, "backup kept at") {
		t.Errorf("stderr does not point at the backup: %q", stderr)
	}
	assertClean(t, sentinel, "", stderr)
}

func TestCreate(t *testing.T) {
	h := newHarness(t)
	path := h.localFile(t, "app.env", "export A=1\n", 0o600)
	stdout, _, code := runCode(t, bytes.NewBufferString("v\n"), "set", "NEW", "-f", path, "--from", "-", "--json")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	var res map[string]any
	if err := json.Unmarshal([]byte(stdout), &res); err != nil {
		t.Fatal(err)
	}
	if res["action"] != "created" || res["line"] != float64(2) {
		t.Errorf("json = %v", res)
	}
	if data, _ := os.ReadFile(path); string(data) != "export A=1\nexport NEW=v\n" {
		t.Errorf("file = %q", data)
	}
}

// TestSentinelNewPaths extends the no-leak scan to every v0.2 path: create,
// list, describe, backups, verbose steps, remote progress, and JSON errors
// raised by files that hold the secret.
func TestSentinelNewPaths(t *testing.T) {
	h := newHarness(t)
	path := h.localFile(t, "app.env", "KEY="+sentinel+"\nDUP="+sentinel+"\nDUP=x\n", 0o600)
	h.remoteFile(t, "/srv/app.env", "KEY=old\n", 0o600)
	runs := []struct {
		stdin string
		args  []string
	}{
		{sentinel + "\n", []string{"set", "NEW", "-f", path, "--from", "-", "-v"}},
		{sentinel + "\n", []string{"set", "KEY", "-f", "fakehost:/srv/app.env", "--from", "-", "-v", "--json"}},
		{"", []string{"list", "-f", path}},
		{"", []string{"list", "-f", path, "--json"}},
		{"", []string{"describe", "KEY", "-f", path}},
		{"", []string{"describe", "DUP", "-f", path, "--json"}},
		{sentinel + "\n", []string{"set", "DUP", "-f", path, "--from", "-"}},
		{sentinel + "\n", []string{"set", "KEY", "-f", path, "--from", "-", "--json"}},
		{sentinel + "'$\n", []string{"set", "NEW", "-f", path, "--from", "-", "--json"}},
		{"", []string{"backups", "-f", path}},
		{"", []string{"describe", "KEY", "-f", "fakehost:/srv/app.env", "--debug"}},
	}
	for _, r := range runs {
		stdout, stderr, _ := runCode(t, bytes.NewBufferString(r.stdin), r.args...)
		if strings.Contains(stdout, sentinel) || strings.Contains(stderr, sentinel) {
			t.Errorf("%v leaked the value:\nstdout %q\nstderr %q", r.args, stdout, stderr)
		}
	}
	assertNoSentinelInArgv(t, h)
}

// TestUnchangedSkipsSinks: when the file already holds the value, neither
// the clipboard nor 1Password is written, matching "nothing written".
func TestUnchangedSkipsSinks(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	opFixture(t, dir)
	clipOut := filepath.Join(dir, "clip.txt")
	editOut := filepath.Join(dir, "op-edit.json")
	t.Setenv(envClipOut, clipOut)
	t.Setenv(envOpEditOut, editOut)
	path := h.localFile(t, "app.env", "KEY=same\n", 0o600)
	stdout, _, code := runCode(t, bytes.NewBufferString("same\n"), "set", "KEY", "-f", path,
		"--from", "-", "--copy", "--save", "op://Personal/api/apikey", "--json")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	var res map[string]any
	if err := json.Unmarshal([]byte(stdout), &res); err != nil || res["action"] != "unchanged" || res["clipboard"] != false || res["preview"] != false {
		t.Errorf("json = %v (%v)", res, err)
	}
	for _, f := range []string{clipOut, editOut} {
		if _, err := os.Stat(f); err == nil {
			t.Errorf("%s written for an unchanged value", filepath.Base(f))
		}
	}
}

// TestTerminalRendering pins the human table of list and the printed
// paths of backups.
func TestTerminalRendering(t *testing.T) {
	h := newHarness(t)
	path := h.localFile(t, "app.env", "API_KEY=x\nEMPTY=\n", 0o600)
	var out ttyBuffer
	if code := cmd.Run(t.Context(), []string{"list", "-f", path, "--no-color"}, bytes.NewReader(nil), &out, &bytes.Buffer{}, cmd.WithUserConfigDir(t.TempDir())); code != 0 {
		t.Fatalf("exit %d", code)
	}
	got := out.String()
	for _, want := range []string{path + " (0600)\n", "  API_KEY  line 1  ✓ set\n", "  EMPTY    line 2  ✗ empty\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("table missing %q:\n%s", want, got)
		}
	}
	if _, _, code := runCode(t, bytes.NewBufferString("y\n"), "set", "API_KEY", "-f", path, "--from", "-"); code != 0 {
		t.Fatal(code)
	}
	backups, _ := filepath.Glob(path + ".bak-keymaker-*")
	stdout, _, code := runCode(t, nil, "backups", "-f", path)
	if code != 0 || len(backups) != 1 || stdout != backups[0]+"\n" {
		t.Errorf("backups = %q (exit %d), want %v", stdout, code, backups)
	}
}

// slowReader delivers its value only after delay, standing in for a pipe
// that has not produced the secret yet.
type slowReader struct {
	delay time.Duration
	data  string
}

func (r slowReader) Read(p []byte) (int, error) {
	time.Sleep(r.delay)
	return copy(p, r.data), io.EOF
}

// TestTimeoutBoundsStdin: --timeout bounds the --from - read, and a value
// delivered after the deadline is neither written nor backed up.
func TestTimeoutBoundsStdin(t *testing.T) {
	h := newHarness(t)
	path := h.localFile(t, "app.env", "KEY=old\n", 0o600)
	var out, errs bytes.Buffer
	start := time.Now()
	code := cmd.Run(t.Context(),
		[]string{"set", "KEY", "-f", path, "--from", "-", "--timeout", "100ms", "--json"},
		slowReader{delay: 2 * time.Second, data: "late\n"}, &out, &errs, cmd.WithUserConfigDir(t.TempDir()))
	elapsed := time.Since(start)

	if code != cmd.ExitFailure {
		t.Fatalf("exit = %d, want %d; stderr %q", code, cmd.ExitFailure, errs.String())
	}
	if elapsed > time.Second {
		t.Errorf("waited %s for a late value; --timeout did not bound stdin", elapsed)
	}
	if out.Len() != 0 {
		t.Errorf("stdout = %q, want empty", out.String())
	}
	var e errorEnvelope
	if err := json.Unmarshal(errs.Bytes(), &e); err != nil {
		t.Fatalf("stderr is not a JSON error: %q", errs.String())
	}
	if e.Error.Code != "TIMEOUT" || !e.Error.Retryable || !strings.Contains(e.Error.Run, "--timeout") {
		t.Errorf("error = %+v, want TIMEOUT with a --timeout hint", e.Error)
	}
	if data, _ := os.ReadFile(path); string(data) != "KEY=old\n" {
		t.Errorf("file written after the deadline: %q", data)
	}
	if bak, _ := filepath.Glob(path + ".bak-keymaker-*"); len(bak) != 0 {
		t.Errorf("backup written after the deadline: %v", bak)
	}
}

// TestStdinFileHint: -f - is refused with an explanation, not a touch hint.
func TestStdinFileHint(t *testing.T) {
	_, stderr, code := runCode(t, nil, "list", "-f", "-")
	if code != cmd.ExitNotFound {
		t.Fatalf("exit = %d, want %d; stderr %q", code, cmd.ExitNotFound, stderr)
	}
	if !strings.Contains(stderr, "--from -") || strings.Contains(stderr, "touch -") {
		t.Errorf("stderr %q lacks a usable -f - hint", stderr)
	}
}
