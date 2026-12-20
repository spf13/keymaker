package target

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDiscoverLocal(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		".env":                      "A=1\n",
		".env.local":                "B=1\n",
		"prod.env":                  "C=1\n",
		"nested/app.env":            "D=1\n",
		".env.example":              "E=1\n",
		".env.sample":               "F=1\n",
		".env.template":             "G=1\n",
		"prod.env.bak-keymaker-abc": "H=1\n",
		"notes.txt":                 "I=1\n",
	}
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	found, skipped, err := Discover(context.Background(), dir, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(skipped) != 0 {
		t.Errorf("skipped = %v", skipped)
	}
	var got []string
	for _, f := range found {
		got = append(got, f.Display)
		if f.Mode != 0o600 {
			t.Errorf("%s mode = %o", f.Display, f.Mode)
		}
		if f.Target.Host() != "" {
			t.Errorf("%s is not local", f.Display)
		}
	}
	want := []string{".env", ".env.local", "prod.env"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("found = %v, want %v", got, want)
	}
}

func TestDiscoverLocalMissingDir(t *testing.T) {
	_, _, err := Discover(context.Background(), filepath.Join(t.TempDir(), "nope"), "", nil)
	if err == nil {
		t.Fatal("missing dir accepted")
	}
}

func TestDiscoverHonorsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := Discover(ctx, t.TempDir(), "", nil); err == nil {
		t.Fatal("cancelled discovery returned no error")
	}
}

func TestValidPattern(t *testing.T) {
	for _, ok := range []string{"~/.env", "~/.config/*.env", "~/.config/*/*.env", "/etc/app.env", ".env", "a-b.env"} {
		if err := validPattern(ok); err != nil {
			t.Errorf("validPattern(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{
		"", "-rf", "~/.env; rm -rf /", "~/.env && id", "~/$(id).env",
		"~/.env`id`", "~/.env\nid", "~/.env 'x'", "~/.env|x", "a b.env",
	} {
		if err := validPattern(bad); err == nil {
			t.Errorf("validPattern(%q) accepted an injection risk", bad)
		}
	}
}

func TestRemoteProbeQuotesNothingFromConfig(t *testing.T) {
	script := remoteProbe([]string{"~/.env", "~/.config/*.env"})
	if !strings.HasPrefix(script, "h=${HOME:-}") || !strings.HasSuffix(script, "exit 0") {
		t.Fatalf("script = %q", script)
	}
	for _, want := range []string{"for f in ~/.env ~/.config/*.env; do", `printf 'F\t%s\t%s\n'`, `printf 'R\t%s\n'`} {
		if !strings.Contains(script, want) {
			t.Errorf("script misses %q:\n%s", want, script)
		}
	}
}

func TestParseProbe(t *testing.T) {
	out := []byte("F\t600\t~/.env\n" +
		"F\t? /etc/app.env\n" + // malformed separator
		"F\t?\t/etc/app.env\n" +
		"R\t~/.secrets/locked.env\n" +
		"X\tjunk\n" +
		"F\t644\t~bad:colon\n" +
		"F\t600\t~/.env\n") // duplicate display path
	found, skipped, err := parseProbe("web01", out)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 2 {
		t.Fatalf("found = %+v, want 2", found)
	}
	if found[0].Display != "/etc/app.env" || found[0].Mode != 0 || found[0].Target.String() != "web01:/etc/app.env" {
		t.Errorf("found[0] = %+v", found[0])
	}
	if found[1].Display != "~/.env" || found[1].Mode != 0o600 {
		t.Errorf("found[1] = %+v", found[1])
	}
	if len(skipped) != 1 || skipped[0] != "~/.secrets/locked.env" {
		t.Errorf("skipped = %v", skipped)
	}
}

func TestParseProbeBoundedAllocOnNewlines(t *testing.T) {
	in := bytes.Repeat([]byte{'\n'}, 1<<20)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	found, skipped, err := parseProbe("web01", in)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if found != nil {
		t.Fatalf("found = %#v, want nil", found)
	}
	if skipped != nil {
		t.Fatalf("skipped = %#v, want nil", skipped)
	}
	const maxAlloc = 8 << 20 // 8 MiB ceiling vs 110 MiB before cap
	if delta := after.TotalAlloc - before.TotalAlloc; delta > maxAlloc {
		t.Fatalf("parseProbe allocated %d bytes on 1 MiB newlines, want <= %d", delta, maxAlloc)
	}
}

func TestShPathExpandsHome(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"~/.env", `"$HOME"/'.env'`},
		{"~/my app's.env", `"$HOME"/'my app'\''s.env'`},
		{"/etc/app.env", `'/etc/app.env'`},
		{"~/", `"$HOME"/''`},
	} {
		if got := shPath(tc.in); got != tc.want {
			t.Errorf("shPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestDisplayQualifiesHost(t *testing.T) {
	local, _ := Parse("app.env")
	remote, _ := Parse("web01:app.env")
	if got := local.Display("app.env"); got != "app.env" {
		t.Errorf("local Display = %q", got)
	}
	if got := remote.Display("~/.env"); got != "web01:~/.env" {
		t.Errorf("remote Display = %q", got)
	}
}
