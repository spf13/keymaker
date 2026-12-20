package target

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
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
	slices.SortFunc(found, func(a, b Found) int { return strings.Compare(a.Display, b.Display) })
	return found, nil
}

// ErrBadPattern means a configured file pattern could change how the remote
// shell reads the probe.
var ErrBadPattern = errors.New("bad file pattern")

// validPattern is deliberately narrow: no quotes, spaces, semicolons, dollar
// signs, backticks or newlines can reach the remote shell, and a pattern can
// never start with '-' (which a command might read as a flag). Globs, '~',
// '.', '/' and '-' stay available because they are what file patterns use.
func validPattern(p string) error {
	if p == "" || len(p) > 4096 || !isPatternChar(p[0], false) {
		return fmt.Errorf("%w: %q", ErrBadPattern, p)
	}
	for i := 1; i < len(p); i++ {
		if !isPatternChar(p[i], true) {
			return fmt.Errorf("%w: %q", ErrBadPattern, p)
		}
	}
	return nil
}

func isPatternChar(c byte, allowDash bool) bool {
	if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '.', '_', '/', '~', '+', '*', '?':
		return true
	case '-':
		return allowDash
	}
	return false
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
	rest := string(out)
	if rest == "" {
		return nil, nil, nil
	}
	hint := min(strings.Count(rest, "\n")+1, 64)
	hostOK := isValidHost(host)
	var found []Found
	var skipped []string
	var seen map[string]bool
	for len(rest) > 0 {
		nl := strings.IndexByte(rest, '\n')
		var line string
		if nl < 0 {
			line = rest
			rest = ""
		} else {
			line = rest[:nl]
			rest = rest[nl+1:]
		}
		if len(line) < 2 || line[1] != '\t' {
			continue
		}
		switch line[0] {
		case 'F':
			if !hostOK {
				continue
			}
			tail := line[2:]
			tab := strings.IndexByte(tail, '\t')
			if tab < 0 {
				continue
			}
			modeStr := tail[:tab]
			display := tail[tab+1:]
			if strings.IndexByte(display, '\t') >= 0 || !validDisplay(display) {
				continue
			}
			if seen == nil {
				seen = make(map[string]bool, hint)
			} else if seen[display] {
				continue
			}
			seen[display] = true
			tgt, err := New(host, display)
			if err != nil {
				// One malformed record must not cost the whole probe, and
				// a target discovery hands out carries New's invariants.
				continue
			}
			if found == nil {
				found = make([]Found, 0, hint)
			}
			found = append(found, Found{
				Target:  tgt,
				Display: display,
				Mode:    parseProbeMode(modeStr),
			})
		case 'R':
			display := line[2:]
			if strings.IndexByte(display, '\t') >= 0 || !validDisplay(display) {
				continue
			}
			if seen == nil {
				seen = make(map[string]bool, hint)
			} else if seen[display] {
				continue
			}
			seen[display] = true
			skipped = append(skipped, display)
		}
	}
	slices.SortFunc(found, func(a, b Found) int { return strings.Compare(a.Display, b.Display) })
	slices.Sort(skipped)
	return found, skipped, nil
}

// validDisplay rejects paths that cannot be shown safely or carried in a
// target spec.
func validDisplay(p string) bool {
	if p == "" || len(p) > 4096 {
		return false
	}
	for i := range len(p) {
		c := p[i]
		if c == ':' || (c <= '\r' && (c == 0 || c == '\r' || c == '\n')) {
			return false
		}
	}
	return true
}

// parseProbeMode accepts stat's octal output; anything else means unknown.
func parseProbeMode(s string) os.FileMode {
	if s == "" || s == "?" {
		return 0
	}
	m, err := parseModeString(s)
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
