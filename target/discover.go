package target

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Found is one config file discovery located. Mode is 0 when the host did
// not report one.
type Found struct {
	Target Target
	// Display is the path as the user would write it: cwd-relative for a
	// local file, home-relative ("~/.env") for a remote one.
	Display string
	Mode    os.FileMode
}

// wellKnownRemote are probed on every remote host, in addition to the host's
// configured patterns. They are the usual homes of a user's secrets.
var wellKnownRemote = []string{
	"~/.env",
	"~/.config/*.env",
	"~/.config/*/*.env",
	"~/.secrets/*.env",
}

// skipNames are template files: they document the shape of a secret file and
// must never be written.
var skipNames = map[string]bool{
	".env.example":  true,
	".env.sample":   true,
	".env.template": true,
}

// localCandidate reports whether name is a secret file worth showing.
func localCandidate(name string) bool {
	if skipNames[name] || strings.Contains(name, backupPrefix) {
		return false
	}
	return name == ".env" || name == ".env.local" || strings.HasSuffix(name, ".env")
}

// Discover finds config files. A local target (host "") is a shallow,
// non-recursive scan of dir. A remote one is a single BatchMode ssh probe of
// the configured patterns plus the well-known secret paths; unreadable paths
// are returned separately for --verbose rather than failing the probe.
//
// Files are returned sorted by display path, so output is deterministic.
func Discover(ctx context.Context, dir, host string, patterns []string) ([]Found, []string, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if host == "" {
		found, err := discoverLocal(dir)
		return found, nil, err
	}
	return discoverRemote(ctx, host, patterns)
}

func discoverLocal(dir string) ([]Found, error) {
	if dir == "" {
		dir = "."
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", dir, err)
	}
	var found []Found
	for _, e := range entries {
		name := e.Name()
		if !localCandidate(name) {
			continue
		}
		path := filepath.Join(dir, name)
		fi, err := os.Stat(path)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		found = append(found, Found{
			Target:  Target{path: path},
			Display: name,
			Mode:    fi.Mode().Perm(),
		})
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Display < found[j].Display })
	return found, nil
}

// ErrBadPattern means a configured file pattern could change how the remote
// shell reads the probe.
var ErrBadPattern = errors.New("bad file pattern")

// patternRE is deliberately narrow: no quotes, spaces, semicolons, dollar
// signs, backticks or newlines can reach the remote shell, and a pattern can
// never start with '-' (which a command might read as a flag). Globs, '~',
// '.', '/' and '-' stay available because they are what file patterns use.
var patternRE = regexp.MustCompile(`^[A-Za-z0-9._/~+*?][A-Za-z0-9._/~+*?-]*$`)

func validPattern(p string) error {
	if p == "" || len(p) > 4096 || !patternRE.MatchString(p) {
		return fmt.Errorf("%w: %q", ErrBadPattern, p)
	}
	return nil
}

// discoverRemote runs one ssh probe. The script is fixed text; every pattern
// is validated first, so a hostile config cannot inject shell syntax.
func discoverRemote(ctx context.Context, host string, patterns []string) ([]Found, []string, error) {
	all := make([]string, 0, len(patterns)+len(wellKnownRemote))
	seen := map[string]bool{}
	for _, p := range append(append([]string{}, patterns...), wellKnownRemote...) {
		if seen[p] {
			continue
		}
		if err := validPattern(p); err != nil {
			return nil, nil, err
		}
		seen[p] = true
		all = append(all, p)
	}
	out, err := (Target{host: host}).ssh(ctx, remoteProbe(all))
	if err != nil {
		return nil, nil, err
	}
	return parseProbe(host, out)
}

// remoteProbe is the single remote shell script discovery runs. It prints
// one record per existing file: "F<TAB>MODE<TAB>PATH", or "R<TAB>PATH" for a
// file that exists but cannot be read. Paths under $HOME are shown with a
// leading "~" so output is stable across hosts.
func remoteProbe(patterns []string) string {
	var b strings.Builder
	b.WriteString("h=${HOME:-}\nfor f in")
	for _, p := range patterns {
		b.WriteString(" ")
		b.WriteString(p)
	}
	b.WriteString("; do\n")
	b.WriteString(`[ -f "$f" ] || continue` + "\n")
	b.WriteString(`if [ -n "$h" ]; then case $f in "$h"/*) p="~/${f#"$h"/}" ;; *) p=$f ;; esac; else p=$f; fi` + "\n")
	b.WriteString("if [ -r \"$f\" ]; then\n")
	b.WriteString("  m=$(stat -c %a -- \"$f\" 2>/dev/null || stat -f %Lp \"$f\" 2>/dev/null)\n")
	b.WriteString("  printf 'F\\t%s\\t%s\\n' \"${m:-?}\" \"$p\"\n")
	b.WriteString("else\n")
	b.WriteString("  printf 'R\\t%s\\n' \"$p\"\n")
	b.WriteString("fi\ndone\nexit 0")
	return b.String()
}

// parseProbe reads remoteProbe's records, dropping anything malformed.
func parseProbe(host string, out []byte) ([]Found, []string, error) {
	var found []Found
	var skipped []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		switch {
		case len(f) == 3 && f[0] == "F" && validDisplay(f[2]):
			if seen[f[2]] {
				continue
			}
			t, err := New(host, f[2])
			if err != nil {
				continue
			}
			seen[f[2]] = true
			found = append(found, Found{Target: t, Display: f[2], Mode: parseProbeMode(f[1])})
		case len(f) == 2 && f[0] == "R" && validDisplay(f[1]):
			if !seen[f[1]] {
				seen[f[1]] = true
				skipped = append(skipped, f[1])
			}
		}
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Display < found[j].Display })
	sort.Strings(skipped)
	return found, skipped, nil
}

// validDisplay rejects paths that cannot be shown safely or carried in a
// target spec.
func validDisplay(p string) bool {
	return p != "" && len(p) <= 4096 && !strings.ContainsAny(p, "\x00\r\n:")
}

// parseProbeMode accepts stat's octal output; anything else means unknown.
func parseProbeMode(s string) os.FileMode {
	if s == "" || s == "?" {
		return 0
	}
	m, err := parseMode([]byte(s))
	if err != nil {
		return 0
	}
	return m
}

// Display qualifies path with the target's host, for one-line listing.
func (t Target) Display(path string) string {
	if t.host == "" {
		return path
	}
	return t.host + ":" + path
}
