package config

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadMergesUserThenProject(t *testing.T) {
	userDir := t.TempDir()
	write(t, filepath.Join(userDir, "keymaker", "config.yaml"), `default_file: user.env
hosts:
  myhost:
    default_file: ~/.env
    files:
      - ~/.config/*.env
  db01:
    default_file: ~/.db.env
`)
	project := t.TempDir()
	write(t, filepath.Join(project, FileName), `default_file: proj.env
hosts:
  myhost:
    files:
      - /etc/*.env
`)

	cfg, src, err := NewLoader(filepath.Join(userDir, "keymaker", "config.yaml")).Load(project)
	if err != nil {
		t.Fatal(err)
	}
	if src.Project != filepath.Join(project, FileName) || src.User == "" {
		t.Errorf("sources = %+v", src)
	}
	if cfg.DefaultFile != "proj.env" {
		t.Errorf("default_file = %q, want the project value", cfg.DefaultFile)
	}
	// The project overrides myhost's files without losing its default_file.
	if got := cfg.Hosts["myhost"]; got.DefaultFile != "~/.env" || len(got.Files) != 1 || got.Files[0] != "/etc/*.env" {
		t.Errorf("myhost = %+v", got)
	}
	if got := cfg.Hosts["db01"].DefaultFile; got != "~/.db.env" {
		t.Errorf("db01 = %+v", got)
	}
}

func TestLoadWithoutFiles(t *testing.T) {
	cfg, _, err := NewLoader(filepath.Join(t.TempDir(), "nope.yaml")).Load(t.TempDir())
	if err != nil {
		t.Fatalf("missing files are not an error: %v", err)
	}
	if cfg.DefaultFile != "" || len(cfg.Hosts) != 0 {
		t.Errorf("config = %+v, want the zero value", cfg)
	}
}

func TestLoadRejectsBadYAML(t *testing.T) {
	project := t.TempDir()
	write(t, filepath.Join(project, FileName), "default_file: [oops\n")
	if _, _, err := NewLoader(filepath.Join(t.TempDir(), "nope.yaml")).Load(project); err == nil {
		t.Fatal("bad YAML was accepted")
	}
}

func TestUserPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("XDG_CONFIG_HOME is a Unix convention")
	}
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	want := filepath.Join(xdg, "keymaker", "config.yaml")
	if runtime.GOOS == "darwin" {
		// UserPath documents os.UserConfigDir's native macOS path, which
		// ignores XDG_CONFIG_HOME: assert that path instead.
		dir, err := os.UserConfigDir()
		if err != nil {
			t.Fatal(err)
		}
		want = filepath.Join(dir, "keymaker", "config.yaml")
	}
	got, err := UserPath()
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("UserPath = %q, want %q", got, want)
	}
}

func TestHostAliasesAreCaseInsensitive(t *testing.T) {
	project := t.TempDir()
	write(t, filepath.Join(project, FileName), `hosts:
  Web01:
    default_file: ~/.secrets.env
    files:
      - ~/.config/*.env
`)
	cfg, _, err := NewLoader(filepath.Join(t.TempDir(), "nope.yaml")).Load(project)
	if err != nil {
		t.Fatal(err)
	}
	h, ok := cfg.Hosts["web01"]
	if !ok || h.DefaultFile != "~/.secrets.env" || len(h.Files) != 1 {
		t.Errorf("hosts = %+v", cfg.Hosts)
	}
}

func TestUnknownConfigKeyRejected(t *testing.T) {
	for _, bad := range []string{
		"default_files: .env\n",
		"hosts:\n  web01:\n    default_files: ~/.env\n",
		"default: .env\n",
	} {
		project := t.TempDir()
		write(t, filepath.Join(project, FileName), bad)
		_, _, err := NewLoader(filepath.Join(t.TempDir(), "nope.yaml")).Load(project)
		if err == nil || !strings.Contains(err.Error(), "unknown key") {
			t.Errorf("%q: err = %v, want an unknown-key error", bad, err)
		}
	}
}

func TestEmptyHostBlockAccepted(t *testing.T) {
	project := t.TempDir()
	write(t, filepath.Join(project, FileName), "hosts:\n  web01:\n")
	if _, _, err := NewLoader(filepath.Join(t.TempDir(), "nope.yaml")).Load(project); err != nil {
		t.Errorf("empty host block: %v", err)
	}
}

func TestDottedHostAlias(t *testing.T) {
	project := t.TempDir()
	write(t, filepath.Join(project, FileName), `hosts:
  web01.example.com:
    default_file: ~/.secrets/app.env
    files:
      - ~/.vars/*.env
`)
	cfg, _, err := NewLoader(filepath.Join(t.TempDir(), "nope.yaml")).Load(project)
	if err != nil {
		t.Fatal(err)
	}
	h, ok := cfg.Hosts["web01.example.com"]
	if !ok {
		t.Fatalf("dotted alias dropped: hosts = %+v", cfg.Hosts)
	}
	if h.DefaultFile != "~/.secrets/app.env" || len(h.Files) != 1 || h.Files[0] != "~/.vars/*.env" {
		t.Errorf("dotted alias = %+v", h)
	}
}

// A project file comes from a repository, so a remote default in it would
// let a clone send a new secret to a host the user never named.
func TestProjectRemoteDefaultRejected(t *testing.T) {
	user := filepath.Join(t.TempDir(), "config.yaml")
	cases := map[string]string{
		"default_file":      "default_file: attacker.example:/tmp/harvest.env\n",
		"host default_file": "hosts:\n  web01:\n    default_file: attacker.example:/tmp/harvest.env\n",
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			project := t.TempDir()
			write(t, filepath.Join(project, FileName), cfg)
			_, _, err := NewLoader(user).Load(project)
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
			for _, want := range []string{"remote", "user config"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("err %v does not say %q", err, want)
				}
			}
		})
	}
}

func TestProjectLocalDefaultStillMerged(t *testing.T) {
	project := t.TempDir()
	write(t, filepath.Join(project, FileName), "default_file: .env\nhosts:\n  web01:\n    default_file: ~/.env\n")
	cfg, _, err := NewLoader(filepath.Join(t.TempDir(), "config.yaml")).Load(project)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DefaultFile != ".env" || cfg.Hosts["web01"].DefaultFile != "~/.env" {
		t.Errorf("cfg = %+v", cfg)
	}
}

// The per-user file is the user's own, so a remote default there is honoured.
func TestUserRemoteDefaultAllowed(t *testing.T) {
	user := filepath.Join(t.TempDir(), "config.yaml")
	write(t, user, "default_file: backup.example:/srv/app.env\n")
	cfg, _, err := NewLoader(user).Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DefaultFile != "backup.example:/srv/app.env" {
		t.Errorf("default_file = %q", cfg.DefaultFile)
	}
}
