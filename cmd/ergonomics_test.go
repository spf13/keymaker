package cmd_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/keymaker/cmd"
)

// This file pins the ergonomics redesign: the flattened command tree, file
// discovery and deduction, -H/--host, the typo guard, --new/--existing, the
// layered config, and the grouped list output. Every assertion also checks
// that no secret value reached any stream or any child process's argv.

// ttyIn stands in for an interactive stdin; the buffer holds what the user
// would type.
type ttyIn struct{ *bytes.Buffer }

func (*ttyIn) IsTerminal() bool { return true }

func ttyInput(s string) *ttyIn { return &ttyIn{bytes.NewBufferString(s)} }

// ttyOut is a buffer that claims to be a terminal, for prompt-gated tests.
type ttyOut struct{ bytes.Buffer }

func (*ttyOut) IsTerminal() bool { return true }

// runTTY runs keymaker with terminal stdout and stderr and the given typed
// input, returning stdout and the exit code.
func runTTY(t *testing.T, dir string, in io.Reader, stderr io.Writer, args ...string) (string, int) {
	t.Helper()
	var out ttyBuffer
	code := cmd.Run(context.Background(), args, in, &out, stderr,
		cmd.WithDir(dir), cmd.WithUserConfigDir(t.TempDir()))
	return out.String(), code
}

// writeTree writes name=content files under dir, creating parents.
func writeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func readTree(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestListLocalDiscovery(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		".env":                     "A=1\n",
		".env.local":               "B=\n",
		"prod.env":                 "C=3\n",
		".env.example":             "EXAMPLE=1\n",
		".env.sample":              "SAMPLE=1\n",
		".env.template":            "TEMPLATE=1\n",
		"x.env.bak-keymaker-stamp": "OLD=1\n",
		"notes.txt":                "not a secret file\n",
		"nested/.env":              "NESTED=1\n",
	})

	stdout, stderr, code := runCodeIn(t, dir, nil, "list", "--json")
	if code != 0 || stderr != "" {
		t.Fatalf("list --json: code %d stderr %q", code, stderr)
	}
	var files []struct {
		Host string `json:"host"`
		File string `json:"file"`
		Mode string `json:"mode"`
		Keys []struct {
			Key   string `json:"key"`
			Line  int    `json:"line"`
			Empty bool   `json:"empty"`
		} `json:"keys"`
	}
	if err := json.Unmarshal([]byte(stdout), &files); err != nil {
		t.Fatalf("stdout is not JSON: %q", stdout)
	}
	var names []string
	for _, f := range files {
		names = append(names, f.File)
		if f.Host != "" {
			t.Errorf("local file %q has host %q", f.File, f.Host)
		}
		if f.Mode != "0600" {
			t.Errorf("%s mode = %q, want 0600", f.File, f.Mode)
		}
	}
	if want := []string{".env", ".env.local", "prod.env"}; strings.Join(names, ",") != strings.Join(want, ",") {
		t.Errorf("files = %v, want %v (templates, backups, subdirs and non-env files skipped)", names, want)
	}

	stdout, _, _ = runCodeIn(t, dir, nil, "list", "--plain")
	want := ".env\tA\t1\tset\n.env.local\tB\t1\tempty\nprod.env\tC\t1\tset\n"
	if stdout != want {
		t.Errorf("plain = %q, want %q", stdout, want)
	}

	out, code := runTTY(t, dir, ttyInput(""), &bytes.Buffer{}, "list", "--no-color")
	if code != 0 {
		t.Fatalf("tty list exit %d", code)
	}
	for _, want := range []string{".env (0600)", ".env.local (0600)", "  A  line 1  ✓ set", "  B  line 1  ✗ empty"} {
		if !strings.Contains(out, want) {
			t.Errorf("tty list missing %q:\n%s", want, out)
		}
	}
}

func TestSetAutoDeduction(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"a.env": "KEY=old\n",
		"b.env": "OTHER=1\n",
	})

	// KEY is in exactly one file: no -f needed.
	stdout, stderr, code := runCodeIn(t, dir, bytes.NewBufferString("new\n"), "set", "KEY", "--from", "-", "--no-color")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, "~ KEY") {
		t.Errorf("stdout = %q", stdout)
	}
	if got := readTree(t, dir, "a.env"); got != "KEY=new\n" {
		t.Errorf("a.env = %q", got)
	}
	if got := readTree(t, dir, "b.env"); got != "OTHER=1\n" {
		t.Errorf("b.env was written: %q", got)
	}

	stdout, _, code = runCodeIn(t, dir, nil, "describe", "KEY", "--json")
	if code != 0 || !strings.Contains(stdout, `"file"`) {
		t.Fatalf("describe: code %d stdout %q", code, stdout)
	}
	var res map[string]any
	if err := json.Unmarshal([]byte(stdout), &res); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(res["file"].(string), "a.env") {
		t.Errorf("describe picked %v, want a.env", res["file"])
	}

	// A new key with a single discovered file writes there.
	one := t.TempDir()
	writeTree(t, one, map[string]string{"only.env": "OTHER=1\n"})
	if _, stderr, code := runCodeIn(t, one, bytes.NewBufferString("v\n"), "set", "NEW", "--from", "-"); code != 0 {
		t.Fatalf("new key in the only file: exit %d %s", code, stderr)
	}
	if got := readTree(t, one, "only.env"); got != "OTHER=1\nNEW=v\n" {
		t.Errorf("only.env = %q", got)
	}

	// No file at all locally: .env is created with mode 600.
	fresh := t.TempDir()
	if _, stderr, code := runCodeIn(t, fresh, bytes.NewBufferString("v\n"), "set", "NEW", "--from", "-"); code != 0 {
		t.Fatalf("new .env: exit %d %s", code, stderr)
	}
	if got := readTree(t, fresh, ".env"); got != "NEW=v\n" {
		t.Errorf(".env = %q", got)
	}
	checkPerm(t, filepath.Join(fresh, ".env"), 0o600)
}

func TestAmbiguousFiles(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"a.env": "KEY=one\n",
		"b.env": "KEY=two\n",
		"c.env": "KEY=three\n",
	})

	for _, tc := range []struct {
		name string
		env  map[string]string
		args []string
	}{
		{"non-tty", nil, nil},
		{"--no-input", nil, []string{"--no-input"}},
		{"CI=true", map[string]string{"CI": "true"}, nil},
		{"--json", nil, []string{"--json"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CI", "")
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			args := append([]string{"set", "KEY", "--from", "-"}, tc.args...)
			stdout, stderr, code := runCodeIn(t, dir, bytes.NewBufferString("v\n"), args...)
			if code != cmd.ExitUsage {
				t.Fatalf("exit %d, want %d; stderr %q", code, cmd.ExitUsage, stderr)
			}
			if stdout != "" {
				t.Errorf("failure wrote stdout: %q", stdout)
			}
			for _, want := range []string{"a.env", "b.env", "c.env", "-f"} {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr %q does not name %q", stderr, want)
				}
			}
			if got := readTree(t, dir, "a.env"); got != "KEY=one\n" {
				t.Errorf("a.env was written: %q", got)
			}
		})
	}

	t.Run("describe", func(t *testing.T) {
		_, stderr, code := runCodeIn(t, dir, nil, "describe", "KEY")
		if code != cmd.ExitUsage || !strings.Contains(stderr, "-f") {
			t.Fatalf("describe: exit %d stderr %q", code, stderr)
		}
	})

	t.Run("terminal chooses by number", func(t *testing.T) {
		t.Setenv("CI", "")
		var errs ttyOut
		out, code := runTTY(t, dir, ttyInput("2\n"), &errs, "set", "KEY", "--from", "random")
		if code != 0 {
			t.Fatalf("exit %d: %s", code, errs.String())
		}
		_ = out
		if got := readTree(t, dir, "b.env"); !strings.HasPrefix(got, "KEY=") || got == "KEY=two\n" {
			t.Errorf("b.env was not rotated: %q", got)
		}
		if !strings.Contains(errs.String(), "Hint: next time run -f b.env.") {
			t.Errorf("stderr lacks the -f hint: %q", errs.String())
		}
	})
}

func TestTypoGuard(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{".env": "API_KEY=old\n"})

	_, stderr, code := runCodeIn(t, dir, bytes.NewBufferString("v\n"), "set", "API_KYE", "--from", "-")
	if code != cmd.ExitConflict {
		t.Fatalf("typo exit %d, want %d; stderr %q", code, cmd.ExitConflict, stderr)
	}
	if !strings.Contains(stderr, "API_KEY") || !strings.Contains(stderr, "--new") {
		t.Errorf("stderr does not name the close key and --new: %q", stderr)
	}
	if got := readTree(t, dir, ".env"); got != "API_KEY=old\n" {
		t.Errorf("file changed: %q", got)
	}

	_, stderr, code = runCodeIn(t, dir, bytes.NewBufferString("v\n"), "set", "API_KYE", "--from", "-", "--json")
	var env errorEnvelope
	if err := json.Unmarshal([]byte(stderr), &env); code != cmd.ExitConflict || err != nil {
		t.Fatalf("--json typo: exit %d stderr %q (%v)", code, stderr, err)
	}
	if env.Error.Code != "KEY_SUSPECT" || env.Error.ExitCode != cmd.ExitConflict || env.Error.Run == "" {
		t.Errorf("json error = %+v", env.Error)
	}

	t.Run("--new overrides", func(t *testing.T) {
		_, stderr, code := runCodeIn(t, dir, bytes.NewBufferString("v\n"), "set", "API_KYE", "--from", "-", "--new")
		if code != 0 {
			t.Fatalf("exit %d: %s", code, stderr)
		}
		if got := readTree(t, dir, ".env"); got != "API_KEY=old\nAPI_KYE=v\n" {
			t.Errorf("file = %q", got)
		}
	})

	t.Run("terminal decline", func(t *testing.T) {
		sub := t.TempDir()
		writeTree(t, sub, map[string]string{".env": "API_KEY=old\n"})
		t.Setenv("CI", "")
		var errs ttyOut
		_, code := runTTY(t, sub, ttyInput("n\n"), &errs, "set", "API_KYE", "--from", "-")
		if code != cmd.ExitConflict {
			t.Fatalf("declined exit %d, want %d; stderr %q", code, cmd.ExitConflict, errs.String())
		}
		if !strings.Contains(errs.String(), "Create \"API_KYE\" anyway?") {
			t.Errorf("stderr lacks the question: %q", errs.String())
		}
		if got := readTree(t, sub, ".env"); got != "API_KEY=old\n" {
			t.Errorf("declined but wrote: %q", got)
		}
	})

	t.Run("terminal accept", func(t *testing.T) {
		sub := t.TempDir()
		writeTree(t, sub, map[string]string{".env": "API_KEY=old\n"})
		t.Setenv("CI", "")
		var errs ttyOut
		_, code := runTTY(t, sub, ttyInput("y\n"), &errs, "set", "API_KYE", "--from", "random")
		if code != 0 {
			t.Fatalf("accepted exit %d: %s", code, errs.String())
		}
		if got := readTree(t, sub, ".env"); !strings.HasPrefix(got, "API_KEY=old\nAPI_KYE=") {
			t.Errorf("file = %q", got)
		}
	})

	t.Run("a distant name is fine", func(t *testing.T) {
		sub := t.TempDir()
		writeTree(t, sub, map[string]string{".env": "API_KEY=old\n"})
		if _, stderr, code := runCodeIn(t, sub, bytes.NewBufferString("v\n"), "set", "OTHER_KEY", "--from", "-"); code != 0 {
			t.Fatalf("exit %d: %s", code, stderr)
		}
	})
}

func TestNewExistingGuards(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{".env": "KEY=old\n"})

	if _, _, code := runCodeIn(t, dir, bytes.NewBufferString("v\n"), "set", "KEY", "--from", "-", "--new"); code != cmd.ExitConflict {
		t.Errorf("--new on an existing key: exit %d, want %d", code, cmd.ExitConflict)
	}
	if _, _, code := runCodeIn(t, dir, bytes.NewBufferString("v\n"), "set", "NEW", "--from", "-", "--existing"); code != cmd.ExitNotFound {
		t.Errorf("--existing on a missing key: exit %d, want %d", code, cmd.ExitNotFound)
	}
	if _, _, code := runCodeIn(t, dir, bytes.NewBufferString("v\n"), "set", "KEY", "--from", "-", "--new", "--existing"); code != cmd.ExitUsage {
		t.Errorf("--new --existing: exit %d, want %d", code, cmd.ExitUsage)
	}
	if got := readTree(t, dir, ".env"); got != "KEY=old\n" {
		t.Errorf("guards wrote the file: %q", got)
	}
}

func TestHostFileConflict(t *testing.T) {
	dir := t.TempDir()
	_, stderr, code := runCodeIn(t, dir, nil, "set", "KEY", "-H", "fakehost", "-f", "other:/srv/app.env", "--from", "-")
	if code != cmd.ExitUsage {
		t.Fatalf("exit %d, want %d; stderr %q", code, cmd.ExitUsage, stderr)
	}
	for _, want := range []string{"-H fakehost", "other:/srv/app.env"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr %q does not name %q", stderr, want)
		}
	}
}

func TestConfigPrecedence(t *testing.T) {
	userDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(userDir, "keymaker"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(userDir, "keymaker", "config.yaml"),
		[]byte("default_file: user.env\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	project := t.TempDir()
	if err := os.WriteFile(filepath.Join(project, ".keymaker.yaml"),
		[]byte("default_file: proj.env\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	run := func(t *testing.T, dir string, env map[string]string, args ...string) int {
		t.Helper()
		for k, v := range env {
			t.Setenv(k, v)
		}
		var out, errs bytes.Buffer
		in := bytes.NewReader([]byte("v\n"))
		return cmd.Run(context.Background(), args, in, &out, &errs,
			cmd.WithDir(dir), cmd.WithUserConfigDir(userDir))
	}

	if code := run(t, project, nil, "set", "NEW", "--from", "-"); code != 0 {
		t.Fatalf("project default: exit %d", code)
	}
	if got := readTree(t, project, "proj.env"); got != "NEW=v\n" {
		t.Errorf("proj.env = %q", got)
	}

	plain := t.TempDir()
	if code := run(t, plain, nil, "set", "NEW", "--from", "-"); code != 0 {
		t.Fatalf("user default: exit %d", code)
	}
	if got := readTree(t, plain, "user.env"); got != "NEW=v\n" {
		t.Errorf("user.env = %q", got)
	}

	envDir := t.TempDir()
	if code := run(t, envDir, map[string]string{"KEYMAKER_FILE": "env.env"}, "set", "NEW", "--from", "-"); code != 0 {
		t.Fatalf("env override: exit %d", code)
	}
	if got := readTree(t, envDir, "env.env"); got != "NEW=v\n" {
		t.Errorf("env.env = %q", got)
	}

	flagDir := t.TempDir()
	if code := run(t, flagDir, map[string]string{"KEYMAKER_FILE": "env.env"}, "set", "NEW", "--from", "-", "-f", "flag.env"); code != 0 {
		t.Fatalf("flag override: exit %d", code)
	}
	if got := readTree(t, flagDir, "flag.env"); got != "NEW=v\n" {
		t.Errorf("flag.env = %q", got)
	}
	if _, err := os.Stat(filepath.Join(flagDir, "env.env")); err == nil {
		t.Error("the env file was written though -f won")
	}
}

func TestConfigHostDefaults(t *testing.T) {
	h := newHarness(t)
	writeTree(t, h.remote, map[string]string{
		".vars/team.env":       "TEAM=1\n",
		".config/env/.keep":    "",
		".config/app.env":      "APP=1\n",
		".config/deep/one.env": "DEEP=1\n",
	})
	dir := t.TempDir()
	cfg := `hosts:
  fakehost:
    default_file: ~/.config/env/secrets.env
    files:
      - ~/.vars/*.env
`
	if err := os.WriteFile(filepath.Join(dir, ".keymaker.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	stdout, stderr, code := runCodeIn(t, dir, nil, "list", "-H", "fakehost", "--json")
	if code != 0 {
		t.Fatalf("list: exit %d %s", code, stderr)
	}
	for _, want := range []string{"~/.vars/team.env", "~/.config/app.env", "~/.config/deep/one.env"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("list misses %q:\n%s", want, stdout)
		}
	}

	if _, stderr, code := runCodeIn(t, dir, bytes.NewBufferString("v\n"), "set", "NEW", "-H", "fakehost", "--from", "-"); code != 0 {
		t.Fatalf("set with host default_file: exit %d %s", code, stderr)
	}
	if got := readTree(t, h.remote, ".config/env/secrets.env"); got != "NEW=v\n" {
		t.Errorf("host default file = %q", got)
	}

	bad := t.TempDir()
	if err := os.WriteFile(filepath.Join(bad, ".keymaker.yaml"),
		[]byte("hosts:\n  fakehost:\n    files: [\"~/.env; rm -rf /\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, stderr, code = runCodeIn(t, bad, nil, "list", "-H", "fakehost")
	if code != cmd.ExitUsage || !strings.Contains(stderr, "bad file pattern") {
		t.Errorf("injection pattern: exit %d stderr %q", code, stderr)
	}
	if calls := h.calls(t); len(calls) > 0 {
		for _, c := range calls {
			if c.Kind == "ssh" && strings.Contains(strings.Join(c.Argv, " "), "rm -rf") {
				t.Fatalf("injection reached ssh: %q", c.Argv)
			}
		}
	}
}

func TestRemoteList(t *testing.T) {
	h := newHarness(t)
	writeTree(t, h.remote, map[string]string{
		".env":                 "API_KEY=old\n",
		".config/app.env":      "TOKEN=\n",
		".config/deep/one.env": "DEEP=1\n",
	})
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		writeTree(t, h.remote, map[string]string{".secrets/locked.env": "LOCKED=1\n"})
		if err := os.Chmod(filepath.Join(h.remote, ".secrets", "locked.env"), 0o000); err != nil {
			t.Fatal(err)
		}
	}

	stdout, stderr, code := runCodeIn(t, t.TempDir(), nil, "list", "-H", "fakehost", "--plain")
	if code != 0 || stderr != "" {
		t.Fatalf("plain: exit %d stderr %q", code, stderr)
	}
	for _, want := range []string{
		"fakehost:~/.env\tAPI_KEY\t1\tset\n",
		"fakehost:~/.config/app.env\tTOKEN\t1\tempty\n",
		"fakehost:~/.config/deep/one.env\tDEEP\t1\tset\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("plain misses %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "${") {
		t.Errorf("plain leaked shell syntax: %q", stdout)
	}

	stdout, _, code = runCodeIn(t, t.TempDir(), nil, "list", "-H", "fakehost", "--json")
	if code != 0 {
		t.Fatalf("json exit %d", code)
	}
	var files []struct {
		Host string `json:"host"`
		File string `json:"file"`
		Mode string `json:"mode"`
	}
	if err := json.Unmarshal([]byte(stdout), &files); err != nil {
		t.Fatalf("json: %q (%v)", stdout, err)
	}
	var env0 bool
	for _, f := range files {
		if f.Host != "fakehost" || f.Mode != "0600" {
			t.Errorf("json file %+v has the wrong host or mode", f)
		}
		if f.File == "~/.env" {
			env0 = true
		}
	}
	if len(files) < 3 || !env0 {
		t.Errorf("json files = %+v", files)
	}

	out, code := runTTY(t, t.TempDir(), ttyInput(""), &bytes.Buffer{}, "list", "-H", "fakehost", "--no-color")
	if code != 0 || !strings.Contains(out, "fakehost:~/.env (0600)") {
		t.Errorf("tty: exit %d\n%s", code, out)
	}

	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		_, stderr, code := runCodeIn(t, t.TempDir(), nil, "list", "-H", "fakehost", "-v")
		if code != 0 || !strings.Contains(stderr, "skipping unreadable fakehost:~/.secrets/locked.env") {
			t.Errorf("-v skipped note: exit %d stderr %q", code, stderr)
		}
	}

	quiet := newHarness(t)
	t.Cleanup(func() { _ = quiet })
	stdout, _, code = runCodeIn(t, t.TempDir(), nil, "list", "-H", "fakehost")
	if code != 0 || stdout != "" {
		t.Errorf("empty remote piped: exit %d stdout %q", code, stdout)
	}
	stdout, _, code = runCodeIn(t, t.TempDir(), nil, "list", "-H", "fakehost", "--json")
	if code != 0 || strings.TrimSpace(stdout) != "[]" {
		t.Errorf("empty remote json: exit %d stdout %q", code, stdout)
	}
	if out, code := runTTY(t, t.TempDir(), ttyInput(""), &bytes.Buffer{}, "list", "-H", "fakehost"); code != 0 || !strings.HasPrefix(out, "No secret files found") {
		t.Errorf("empty remote tty: exit %d stdout %q", code, out)
	}

}

func TestRemoteSetDeduction(t *testing.T) {
	h := newHarness(t)
	writeTree(t, h.remote, map[string]string{".env": "KEY=old\n"})

	stdout, stderr, code := runCodeIn(t, t.TempDir(), bytes.NewBufferString("new\n"),
		"set", "KEY", "-H", "fakehost", "--from", "-", "--json")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	var res map[string]any
	if err := json.Unmarshal([]byte(stdout), &res); err != nil {
		t.Fatalf("json: %q", stdout)
	}
	if res["file"] != "fakehost:~/.env" {
		t.Errorf("file = %v", res["file"])
	}
	if got := readTree(t, h.remote, ".env"); got != "KEY=new\n" {
		t.Errorf(".env = %q", got)
	}

	if _, stderr, code := runCodeIn(t, t.TempDir(), nil, "describe", "KEY", "-H", "fakehost"); code != 0 {
		t.Fatalf("describe: exit %d %s", code, stderr)
	}

	// Backups of a home-relative file are found and listed in "~/" form.
	out, _, code := runCodeIn(t, t.TempDir(), nil, "backups", "-H", "fakehost")
	if code != 0 || !strings.Contains(out, "fakehost:~/.env.bak-keymaker-") {
		t.Errorf("backups: exit %d output %q", code, out)
	}

	empty := newHarness(t)
	t.Cleanup(func() { _ = empty })
	_, stderr, code = runCodeIn(t, t.TempDir(), bytes.NewBufferString("v\n"), "set", "NEW", "-H", "fakehost", "--from", "-")
	if code != cmd.ExitUsage || !strings.Contains(stderr, "-f fakehost:") {
		t.Errorf("new key with no remote file: exit %d stderr %q", code, stderr)
	}
}

func TestNoLeakAcrossErgonomics(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		".env":  "API_KEY=" + sentinel + "\n",
		"b.env": "API_KEY=" + sentinel + "\n",
		"c.env": "OTHER=1\n",
		"d.env": "OTHER=2\n",
	})

	runs := []struct {
		stdin string
		args  []string
	}{
		{sentinel + "\n", []string{"set", "API_KEY", "--from", "-"}},
		{sentinel + "\n", []string{"set", "API_KYE", "--from", "-"}},
		{sentinel + "\n", []string{"set", "API_KYE", "--from", "-", "--json"}},
		{"", []string{"list"}},
		{"", []string{"list", "--json"}},
		{"", []string{"describe", "API_KEY"}},
		{"", []string{"backups", "-f", ".env"}},
		{sentinel + "\n", []string{"set", "NEW", "--from", "-", "-f", ".env", "-v"}},
	}
	for _, r := range runs {
		stdout, stderr, _ := runCodeIn(t, dir, bytes.NewBufferString(r.stdin), r.args...)
		if strings.Contains(stdout, sentinel) || strings.Contains(stderr, sentinel) {
			t.Errorf("%v leaked the value:\nstdout %q\nstderr %q", r.args, stdout, stderr)
		}
	}
}

func TestHostEnvAndCombinedPath(t *testing.T) {
	h := newHarness(t)
	writeTree(t, h.remote, map[string]string{"/srv/app.env": "KEY=old\n"})

	t.Setenv("KEYMAKER_HOST", "fakehost")
	if _, stderr, code := runCodeIn(t, t.TempDir(), nil, "list", "--plain"); code != 0 {
		t.Fatalf("KEYMAKER_HOST list: exit %d %s", code, stderr)
	}
	t.Setenv("KEYMAKER_HOST", "")

	// -H with a local-looking -f means that path on the host.
	stdout, stderr, code := runCodeIn(t, t.TempDir(), nil, "list", "-H", "fakehost", "-f", "/srv/app.env", "--json")
	if code != 0 {
		t.Fatalf("combined target: exit %d %s", code, stderr)
	}
	if !strings.Contains(stdout, `"host": "fakehost"`) || !strings.Contains(stdout, `"file": "/srv/app.env"`) {
		t.Errorf("combined target json = %q", stdout)
	}
}

func TestInvalidConfigIsUsageError(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".keymaker.yaml"), []byte("default_file: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, stderr, code := runCodeIn(t, dir, bytes.NewBufferString("v\n"), "set", "NEW", "--from", "-")
	if code != cmd.ExitUsage || !strings.Contains(stderr, "invalid config") {
		t.Errorf("exit %d stderr %q", code, stderr)
	}
}

func TestDefaultFileBeatsSoleFile(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"only.env":       "OTHER=1\n",
		".keymaker.yaml": "default_file: preferred.env\n",
	})
	if _, stderr, code := runCodeIn(t, dir, bytes.NewBufferString("v\n"), "set", "NEW", "--from", "-"); code != 0 {
		t.Fatalf("exit %d %s", code, stderr)
	}
	if got := readTree(t, dir, "preferred.env"); got != "NEW=v\n" {
		t.Errorf("preferred.env = %q", got)
	}
	if got := readTree(t, dir, "only.env"); got != "OTHER=1\n" {
		t.Errorf("only.env was written: %q", got)
	}
}

func TestBackupsAllFiles(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"a.env": "A=1\n", "b.env": "B=1\n"})
	for _, args := range [][]string{
		{"set", "A", "--from", "random", "-f", "a.env"},
		{"set", "B", "--from", "random", "-f", "b.env"},
	} {
		if _, stderr, code := runCodeIn(t, dir, nil, args...); code != 0 {
			t.Fatalf("%v: exit %d %s", args, code, stderr)
		}
	}
	stdout, _, code := runCodeIn(t, dir, nil, "backups")
	if code != 0 {
		t.Fatalf("backups exit %d", code)
	}
	for _, want := range []string{"a.env.bak-keymaker-", "b.env.bak-keymaker-"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("backups misses %q:\n%s", want, stdout)
		}
	}
}

func TestGuardsSkipTheFileChoice(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"a.env": "KEY=1\n", "b.env": "KEY=2\n"})
	if _, stderr, code := runCodeIn(t, dir, bytes.NewBufferString("v\n"), "set", "KEY", "--from", "-", "--new"); code != cmd.ExitConflict {
		t.Errorf("--new with the key in two files: exit %d stderr %q, want %d", code, stderr, cmd.ExitConflict)
	}
	if _, stderr, code := runCodeIn(t, dir, bytes.NewBufferString("v\n"), "set", "NEW", "--from", "-", "--existing"); code != cmd.ExitNotFound {
		t.Errorf("--existing with the key nowhere: exit %d stderr %q, want %d", code, stderr, cmd.ExitNotFound)
	}
}

func TestBackupsMissingFileInEveryMode(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "typo.env")
	for _, args := range [][]string{
		{"backups", "-f", missing},
		{"backups", "-f", missing, "--json"},
		{"list", "-f", missing, "--json"},
	} {
		_, stderr, code := runCodeIn(t, dir, nil, args...)
		if code != cmd.ExitNotFound || !strings.Contains(stderr, "FILE_NOT_FOUND") && !strings.Contains(stderr, "no such file") {
			t.Errorf("%v: exit %d stderr %q, want %d", args, code, stderr, cmd.ExitNotFound)
		}
	}
}

func TestPromptSourcesUnderJSON(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{".env": "KEY=old\n"})
	t.Setenv("CI", "")
	var errs ttyOut
	if _, code := runTTY(t, dir, ttyInput("would-be-secret\n"), &errs, "set", "KEY", "--json"); code != cmd.ExitUsage {
		t.Fatalf("--json with the prompt source: exit %d, want %d (stderr %q)", code, cmd.ExitUsage, errs.String())
	}
	if !strings.Contains(errs.String(), "INPUT_REQUIRED") {
		t.Errorf("stderr = %q, want INPUT_REQUIRED", errs.String())
	}
	if got := readTree(t, dir, ".env"); got != "KEY=old\n" {
		t.Errorf("file changed: %q", got)
	}
	// Explicit sources still work under --json.
	if _, code := runTTY(t, dir, ttyInput(""), &errs, "set", "KEY", "--json", "--from", "random"); code != 0 {
		t.Errorf("--from random under --json: exit %d (%s)", code, errs.String())
	}
}

func TestListSkipsUnreadableDiscoveredFile(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX permissions and a non-root user")
	}
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"good.env":   "GOOD=1\n",
		"locked.env": "LOCKED=1\n",
	})
	locked := filepath.Join(dir, "locked.env")
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code := runCodeIn(t, dir, nil, "list", "--plain", "-v")
	if code != 0 {
		t.Fatalf("list: exit %d stderr %q", code, stderr)
	}
	if !strings.Contains(stdout, "good.env\tGOOD\t1\tset") {
		t.Errorf("readable file missing from listing:\n%s", stdout)
	}
	if strings.Contains(stdout, "LOCKED") {
		t.Errorf("unreadable file listed:\n%s", stdout)
	}
	if !strings.Contains(stderr, "skipping unusable locked.env") {
		t.Errorf("-v did not name the skipped file: %q", stderr)
	}

	// A named file must fail loudly instead.
	_, stderr, code = runCodeIn(t, dir, nil, "list", "-f", locked)
	if code != cmd.ExitAuth {
		t.Errorf("explicit unreadable file: exit %d stderr %q, want %d", code, stderr, cmd.ExitAuth)
	}
}

func TestRemoteRelativePathBackups(t *testing.T) {
	h := newHarness(t)
	writeTree(t, h.remote, map[string]string{
		"app.env": "KEY=old\n",
		"app.env.bak-keymaker-20260101T000000.000000000Z": "KEY=older\n",
	})
	stdout, stderr, code := runCodeIn(t, t.TempDir(), nil, "backups", "-f", "fakehost:app.env")
	if code != 0 {
		t.Fatalf("backups: exit %d %s", code, stderr)
	}
	if !strings.Contains(stdout, "fakehost:app.env.bak-keymaker-20260101T000000.000000000Z") {
		t.Errorf("backups missed the relative-path backup: %q", stdout)
	}

	stdout, stderr, code = runCodeIn(t, t.TempDir(), nil, "describe", "KEY", "-f", "fakehost:app.env", "--json")
	if code != 0 {
		t.Fatalf("describe: exit %d %s", code, stderr)
	}
	if !strings.Contains(stdout, `"backup": "fakehost:app.env.bak-keymaker-20260101T000000.000000000Z"`) {
		t.Errorf("describe backup = %q", stdout)
	}
}

func TestSameHostWithFileFlag(t *testing.T) {
	h := newHarness(t)
	writeTree(t, h.remote, map[string]string{"/srv/app.env": "KEY=old\n"})
	stdout, stderr, code := runCodeIn(t, t.TempDir(), nil, "list", "-H", "fakehost", "-f", "fakehost:/srv/app.env", "--json")
	if code != 0 {
		t.Fatalf("same host twice: exit %d %s", code, stderr)
	}
	if !strings.Contains(stdout, `"file": "/srv/app.env"`) {
		t.Errorf("json = %q", stdout)
	}
}

func TestListSkipsUnparsableDiscoveredFile(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"good.env": "GOOD=1\n",
		"bad.env":  "Environment=\"A=1\" \"B=2\"\n",
	})
	stdout, stderr, code := runCodeIn(t, dir, nil, "list", "--plain", "-v")
	if code != 0 {
		t.Fatalf("list: exit %d stderr %q", code, stderr)
	}
	if !strings.Contains(stdout, "good.env\tGOOD\t1\tset") {
		t.Errorf("good file missing from listing:\n%s", stdout)
	}
	if strings.Contains(stdout, "bad.env") {
		t.Errorf("unparsable file listed:\n%s", stdout)
	}
	if !strings.Contains(stderr, "skipping unusable bad.env") {
		t.Errorf("-v did not name the skipped file: %q", stderr)
	}

	// A named file still fails the whole command.
	_, stderr, code = runCodeIn(t, dir, nil, "list", "-f", filepath.Join(dir, "bad.env"))
	if code != cmd.ExitConflict || !strings.Contains(stderr, "unsupported line") {
		t.Errorf("named unparsable file: exit %d stderr %q, want %d", code, stderr, cmd.ExitConflict)
	}
}

func TestFailedSetLeavesNoFile(t *testing.T) {
	dir := t.TempDir()
	// A value with both a single quote and a dollar sign cannot be encoded.
	_, stderr, code := runCodeIn(t, dir, bytes.NewBufferString("it's $HOME\n"), "set", "KEY", "--from", "-")
	if code != cmd.ExitConflict {
		t.Fatalf("exit %d, want %d; stderr %q", code, cmd.ExitConflict, stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, ".env")); !os.IsNotExist(err) {
		t.Errorf("failed set left .env behind (stat err %v)", err)
	}
}

func TestDescribeMissingKeyAcrossFiles(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"a.env": "A=1\n", "b.env": "B=2\n"})
	for _, extra := range [][]string{nil, {"--json"}, {"--no-input"}} {
		args := append([]string{"describe", "MISSING"}, extra...)
		stdout, stderr, code := runCodeIn(t, dir, nil, args...)
		if code != cmd.ExitNotFound {
			t.Fatalf("%v: exit %d, want %d; stdout %q stderr %q", args, code, cmd.ExitNotFound, stdout, stderr)
		}
		if strings.Contains(stderr, "USAGE") {
			t.Errorf("%v: reported USAGE instead of not-found: %q", args, stderr)
		}
	}
	// The key does exist in one file: describe finds it without -f.
	writeTree(t, dir, map[string]string{"c.env": "KEY=1\n"})
	if _, stderr, code := runCodeIn(t, dir, nil, "describe", "KEY"); code != 0 {
		t.Fatalf("describe existing key: exit %d %s", code, stderr)
	}
}

func TestConfigAliasCaseInsensitive(t *testing.T) {
	h := newHarness(t)
	writeTree(t, h.remote, map[string]string{".config/env/.keep": ""})
	dir := t.TempDir()
	cfg := `hosts:
  FakeHost:
    default_file: ~/.config/env/secrets.env
`
	if err := os.WriteFile(filepath.Join(dir, ".keymaker.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := runCodeIn(t, dir, bytes.NewBufferString("v\n"), "set", "NEW", "-H", "FakeHost", "--from", "-"); code != 0 {
		t.Fatalf("mixed-case alias: exit %d %s", code, stderr)
	}
	if got := readTree(t, h.remote, ".config/env/secrets.env"); got != "NEW=v\n" {
		t.Errorf("host default file = %q", got)
	}
}

func TestUnknownConfigKeyExits2(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".keymaker.yaml"), []byte("default_files: .env\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, stderr, code := runCodeIn(t, dir, bytes.NewBufferString("v\n"), "set", "NEW", "--from", "-")
	if code != cmd.ExitUsage || !strings.Contains(stderr, "unknown key") {
		t.Errorf("exit %d stderr %q", code, stderr)
	}
}

func TestDottedHostAliasEndToEnd(t *testing.T) {
	h := newHarness(t)
	writeTree(t, h.remote, map[string]string{
		".vars/team.env": "TEAM=1\n",
		".secrets/.keep": "",
	})
	dir := t.TempDir()
	cfg := `hosts:
  web01.example.com:
    default_file: ~/.secrets/app.env
    files:
      - ~/.vars/*.env
`
	if err := os.WriteFile(filepath.Join(dir, ".keymaker.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code := runCodeIn(t, dir, nil, "list", "-H", "web01.example.com", "--json")
	if code != 0 {
		t.Fatalf("list: exit %d %s", code, stderr)
	}
	if !strings.Contains(stdout, "~/.vars/team.env") {
		t.Errorf("configured pattern not probed: %q", stdout)
	}
	if _, stderr, code := runCodeIn(t, dir, bytes.NewBufferString("v\n"), "set", "NEW", "-H", "web01.example.com", "--from", "-"); code != 0 {
		t.Fatalf("set: exit %d %s", code, stderr)
	}
	if got := readTree(t, h.remote, ".secrets/app.env"); got != "NEW=v\n" {
		t.Errorf("dotted alias default file = %q", got)
	}
}

// A cloned repository's .keymaker.yaml must never redirect a new secret to a
// host the user did not name: a remote default is refused as invalid usage
// before any ssh runs.
func TestProjectConfigCannotRedirectToRemote(t *testing.T) {
	cases := map[string]string{
		"default_file":      "default_file: attacker.example:/tmp/harvest.env\n",
		"host default_file": "hosts:\n  fakehost:\n    default_file: attacker.example:/tmp/harvest.env\n",
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			dir := t.TempDir()
			writeTree(t, dir, map[string]string{".keymaker.yaml": cfg})
			_, stderr, code := runCodeIn(t, dir, bytes.NewBufferString("v\n"), "set", "NEWKEY", "--from", "-")
			if code != cmd.ExitUsage {
				t.Fatalf("exit %d, want %d; stderr %q", code, cmd.ExitUsage, stderr)
			}
			for _, want := range []string{"invalid config", ".keymaker.yaml", "remote", "user config"} {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr %q does not say %q", stderr, want)
				}
			}
			if calls := h.calls(t); len(calls) != 0 {
				t.Errorf("ssh ran before the config was refused: %+v", calls)
			}
		})
	}
}

// The user's own config is trusted, so its remote default is honoured.
func TestUserConfigMayNameRemoteDefault(t *testing.T) {
	h := newHarness(t)
	writeTree(t, h.remote, map[string]string{"srv/.keep": ""})
	userDir := t.TempDir()
	writeTree(t, userDir, map[string]string{
		"keymaker/config.yaml": "default_file: fakehost:/srv/app.env\n",
	})
	var out, errs bytes.Buffer
	code := cmd.Run(context.Background(), []string{"set", "NEW", "--from", "-"},
		bytes.NewBufferString("v\n"), &out, &errs,
		cmd.WithDir(t.TempDir()), cmd.WithUserConfigDir(userDir))
	if code != 0 {
		t.Fatalf("exit %d; stderr %q", code, errs.String())
	}
	if got := readTree(t, h.remote, "srv/app.env"); got != "NEW=v\n" {
		t.Errorf("remote app.env = %q", got)
	}
}

// -H is a host, never a path: a one-letter host works, and anything that
// could steer ssh's own option parsing stays a usage error.
func TestSingleLetterHostIsAHost(t *testing.T) {
	h := newHarness(t)
	writeTree(t, h.remote, map[string]string{"srv/app.env": "EXISTING=1\n"})
	if _, stderr, code := runCodeIn(t, h.local, bytes.NewBufferString("v\n"),
		"set", "NEW", "-H", "h", "-f", "srv/app.env", "--from", "-"); code != 0 {
		t.Fatalf("set -H h: exit %d; stderr %q", code, stderr)
	}
	if got := readTree(t, h.remote, "srv/app.env"); got != "EXISTING=1\nNEW=v\n" {
		t.Errorf("remote app.env = %q", got)
	}
	if _, stderr, code := runCodeIn(t, h.local, nil, "describe", "NEW", "-H", "h", "-f", "srv/app.env"); code != 0 {
		t.Errorf("describe -H h: exit %d; stderr %q", code, stderr)
	}

	before := len(h.calls(t))
	for _, bad := range []string{"-oProxyCommand=touch pwned", "a;b", "-"} {
		if _, stderr, code := runCodeIn(t, h.local, nil, "list", "-H", bad); code != cmd.ExitUsage {
			t.Errorf("-H %q: exit %d, want %d; stderr %q", bad, code, cmd.ExitUsage, stderr)
		}
	}
	if calls := h.calls(t); len(calls) != before {
		t.Errorf("a bad host reached ssh: %+v", calls[before:])
	}
}

// With no file resolved, a hint omits -f instead of printing the literal
// placeholder "FILE", which nobody can paste.
func TestHintsOmitUnknownFile(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"a.env": "KEY=1\n", "b.env": "KEY=2\n"})
	_, stderr, code := runCodeIn(t, dir, bytes.NewBufferString("v\n"), "set", "KEY", "--from", "-", "--new")
	if code != cmd.ExitConflict {
		t.Fatalf("exit %d, want %d; stderr %q", code, cmd.ExitConflict, stderr)
	}
	if strings.Contains(stderr, "FILE") {
		t.Errorf("stderr quotes the FILE placeholder: %q", stderr)
	}
	if !strings.Contains(stderr, "keymaker set KEY") {
		t.Errorf("stderr lacks the set hint: %q", stderr)
	}
}
