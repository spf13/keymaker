package cmd

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/spf13/keymaker/confedit"
	"github.com/spf13/keymaker/keyfile"
	"github.com/spf13/keymaker/target"
)

// Environment variables name a file or host for one session, such as a CI
// job that rotates several keys in the same place.
const (
	envFile     = "KEYMAKER_FILE"
	envHost     = "KEYMAKER_HOST"
	defaultFile = ".env"
)

// picked is the file a command will act on, with the path as the user
// writes it and the mode discovery already knows.
type picked struct {
	t       target.Target
	display string
	mode    os.FileMode
	// named is true when the user named this file with -f or
	// KEYMAKER_FILE, which makes every problem with it an error rather
	// than a file to skip.
	named bool
}

// fileFlag adds -f/--file. The default is resolved from the environment, the
// config and discovery, in that order, so the flag has no default value.
func fileFlag(c *cobra.Command, file *string) {
	c.Flags().StringVarP(file, "file", "f", "",
		"config file, local path or host:/path over ssh (env "+envFile+")")
	_ = c.MarkFlagFilename("file", "env", "conf")
}

// hostFlag adds -H/--host. -h stays what it has always been: terse help.
func hostFlag(c *cobra.Command, host *string) {
	c.Flags().StringVarP(host, "host", "H", "",
		"act on this host over ssh (env "+envHost+")")
}

// flagOrEnv returns a string flag when it was set, else its environment
// variable. An empty value counts as unset.
func flagOrEnv(c *cobra.Command, flag, env string) (string, bool) {
	if c.Flags().Changed(flag) {
		if v, err := c.Flags().GetString(flag); err == nil && v != "" {
			return v, true
		}
		return "", false
	}
	if v := os.Getenv(env); v != "" {
		return v, true
	}
	return "", false
}

// localTarget resolves a local path against the working directory discovery
// uses, so a relative -f keeps working whatever the process cwd is. A path
// that already names a host is left alone: joining it onto the working
// directory would mangle a configured remote default.
func (g *globals) localTarget(path string) (target.Target, error) {
	if t, err := target.Parse(path); err == nil && t.Remote() {
		return t, nil
	}
	if g.dir == "" || g.dir == "." || filepath.IsAbs(path) {
		return target.Parse(path)
	}
	return target.Parse(filepath.Join(g.dir, path))
}

// at is a target on host: local when host is empty.
func (g *globals) at(host, path string) (target.Target, error) {
	if host == "" {
		return g.localTarget(path)
	}
	return target.New(host, path)
}

// explicitTarget reports the file the user named with -f or KEYMAKER_FILE,
// combining it with -H/--host. When both name a host it is a usage error:
// two ways of saying one thing are refused rather than silently prioritized.
func explicitTarget(c *cobra.Command, g *globals) (picked, bool, error) {
	file, fileSet := flagOrEnv(c, "file", envFile)
	host, hostSet := flagOrEnv(c, "host", envHost)
	if !fileSet {
		if hostSet {
			if err := target.ValidHost(host); err != nil {
				return picked{}, false, err
			}
		}
		return picked{}, false, nil
	}
	t, err := target.Parse(file)
	if err != nil {
		return picked{}, false, err
	}
	if t.Remote() {
		if hostSet && t.Host() != host {
			return picked{}, false, usageError(c, fmt.Errorf(
				"-H %s and -f %s name different hosts; use -f %s and drop -H", host, file, file))
		}
		return picked{t: t, display: t.Path(), named: true}, true, nil
	}
	if hostSet {
		rt, err := target.New(host, t.Path())
		if err != nil {
			return picked{}, false, err
		}
		return picked{t: rt, display: t.Path(), named: true}, true, nil
	}
	lt, err := g.localTarget(t.Path())
	if err != nil {
		return picked{}, false, err
	}
	return picked{t: lt, display: t.Path(), named: true}, true, nil
}

// discover probes the working directory or host for secret files.
func (g *globals) discover(c *cobra.Command, host string) ([]target.Found, []string, error) {
	cfg, err := g.loadConfig()
	if err != nil {
		return nil, nil, err
	}
	var patterns []string
	if host != "" {
		patterns = cfg.Hosts[strings.ToLower(host)].Files
	}
	found, skipped, err := target.Discover(c.Context(), g.dir, host, patterns)
	if err != nil {
		return nil, nil, err
	}
	g.note(c, "found %d secret file(s) in %s", len(found), place(host))
	for _, s := range skipped {
		g.note(c, "skipping unreadable %s", display(host, s))
	}
	return found, skipped, nil
}

// defaultFile is the configured fallback for a new key: the host's
// default_file first, then the global one.
func (g *globals) defaultFile(host string) (string, error) {
	cfg, err := g.loadConfig()
	if err != nil {
		return "", err
	}
	if host != "" {
		if h, ok := cfg.Hosts[strings.ToLower(host)]; ok && h.DefaultFile != "" {
			return h.DefaultFile, nil
		}
	}
	return cfg.DefaultFile, nil
}

// selectTarget picks the one file set or describe acts on:
//   - KEY in exactly one discovered file: that file;
//   - KEY in several: a numbered prompt at a terminal, else exit 2;
//   - KEY nowhere: default_file, the sole discovered file, or .env locally.
//
// A policy of CreateOnly or UpdateOnly short-circuits the choice when the
// key's presence already decides the command: --new with the key somewhere
// is a conflict (5) and --existing with it nowhere is not-found (4).
func selectTarget(c *cobra.Command, g *globals, key string, policy keyfile.Policy) (picked, error) {
	if p, ok, err := explicitTarget(c, g); err != nil || ok {
		return p, err
	}
	host, _ := flagOrEnv(c, "host", envHost)
	if host != "" {
		if err := target.ValidHost(host); err != nil {
			return picked{}, err
		}
	}
	found, _, err := g.discover(c, host)
	if err != nil {
		return picked{}, err
	}
	var matches []target.Found
	for _, f := range found {
		keys, err := keyfile.List(c.Context(), f.Target)
		if err != nil {
			g.note(c, "cannot read %s: %v", display(host, f.Display), err)
			continue
		}
		if hasKey(keys, key) {
			matches = append(matches, f)
		}
	}
	switch len(matches) {
	case 1:
		g.note(c, "%s is in %s", key, display(host, matches[0].Display))
		return fromFound(matches[0]), nil
	case 0:
		if policy == keyfile.UpdateOnly {
			return picked{}, fmt.Errorf("%w: %s in %s", confedit.ErrMissingKey, key, place(host))
		}
		return newKeyTarget(c, g, host, found, key)
	default:
		if policy == keyfile.CreateOnly {
			names := make([]string, 0, len(matches))
			for _, f := range matches {
				names = append(names, display(host, f.Display))
			}
			return picked{}, fmt.Errorf("%w: %s is in %s", confedit.ErrKeyExists, key, strings.Join(names, ", "))
		}
		return chooseFound(c, g, host, matches, key, true)
	}
}

// newKeyTarget resolves where a key that no file holds should be written.
func newKeyTarget(c *cobra.Command, g *globals, host string, found []target.Found, key string) (picked, error) {
	def, err := g.defaultFile(host)
	if err != nil {
		return picked{}, err
	}
	if def != "" {
		t, err := g.at(host, def)
		if err != nil {
			return picked{}, err
		}
		g.note(c, "%s is new; default_file is %s", key, display(host, def))
		return picked{t: t, display: def}, nil
	}
	switch len(found) {
	case 1:
		g.note(c, "%s is new; writing to the only file, %s", key, display(host, found[0].Display))
		return fromFound(found[0]), nil
	case 0:
		if host != "" {
			return picked{}, usageError(c, fmt.Errorf(
				"no secret files found on %s; pass -f %s:<path> to name the file", host, host))
		}
		t, err := g.localTarget(defaultFile)
		if err != nil {
			return picked{}, err
		}
		g.note(c, "%s is new; writing to %s", key, defaultFile)
		return picked{t: t, display: defaultFile}, nil
	}
	return chooseFound(c, g, host, found, key, false)
}

// chooseFound asks which of several files to use. Without a terminal it is a
// usage error that names the files and -f, because writing a secret into an
// arbitrary file is never acceptable.
func chooseFound(c *cobra.Command, g *globals, host string, found []target.Found, key string, present bool) (picked, error) {
	names := make([]string, 0, len(found))
	for _, f := range found {
		names = append(names, display(host, f.Display))
	}
	what := "is in"
	if !present {
		what = "is in none of"
	}
	if !canPrompt(c, g) {
		return picked{}, usageError(c, fmt.Errorf(
			"%q %s %d files (%s); pass -f <path> to choose one, e.g. -f %s",
			key, what, len(names), strings.Join(names, ", "), names[0]))
	}
	idx, err := askChoice(c, g, fmt.Sprintf("%q %s %d files", key, what, len(names)), names)
	if err != nil {
		return picked{}, err
	}
	_, _ = fmt.Fprintf(c.ErrOrStderr(), "Hint: next time run -f %s.\n", names[idx])
	return fromFound(found[idx]), nil
}

// resolveAll lists every file a read-only command should show: the explicit
// one, or all discovered files.
func resolveAll(c *cobra.Command, g *globals) ([]picked, error) {
	if p, ok, err := explicitTarget(c, g); err != nil || ok {
		if err != nil {
			return nil, err
		}
		// Prove the file exists and learn its mode. A stat is enough and
		// never pulls the secret bytes into the process; the remote stat's
		// own "No such file" text classifies a missing file.
		mode, err := p.t.Mode(c.Context())
		if err != nil {
			return nil, err
		}
		p.mode = mode
		return []picked{p}, nil
	}
	host, _ := flagOrEnv(c, "host", envHost)
	if host != "" {
		if err := target.ValidHost(host); err != nil {
			return nil, err
		}
	}
	found, _, err := g.discover(c, host)
	if err != nil {
		return nil, err
	}
	out := make([]picked, 0, len(found))
	for _, f := range found {
		out = append(out, fromFound(f))
	}
	return out, nil
}

// resolveBackups picks the files backups lists: an explicit file, the
// configured default, the sole discovered file, or every discovered file.
func resolveBackups(c *cobra.Command, g *globals) ([]picked, error) {
	if p, ok, err := explicitTarget(c, g); err != nil || ok {
		if err != nil {
			return nil, err
		}
		return []picked{p}, nil
	}
	host, _ := flagOrEnv(c, "host", envHost)
	if host != "" {
		if err := target.ValidHost(host); err != nil {
			return nil, err
		}
	}
	def, err := g.defaultFile(host)
	if err != nil {
		return nil, err
	}
	if def != "" {
		t, err := g.at(host, def)
		if err != nil {
			return nil, err
		}
		return []picked{{t: t, display: def}}, nil
	}
	found, _, err := g.discover(c, host)
	if err != nil {
		return nil, err
	}
	out := make([]picked, 0, len(found))
	for _, f := range found {
		out = append(out, fromFound(f))
	}
	return out, nil
}

func fromFound(f target.Found) picked {
	return picked{t: f.Target, display: f.Display, mode: f.Mode}
}

// display qualifies a path with the host, as list output shows it.
func display(host, path string) string {
	if host == "" {
		return path
	}
	return host + ":" + path
}

func place(host string) string {
	if host == "" {
		return "the working directory"
	}
	return host
}

func hasKey(keys []confedit.Key, key string) bool {
	for _, k := range keys {
		if k.Name == key {
			return true
		}
	}
	return false
}

// listState reads the file's keys and reports whether the file exists. A
// missing file is not an error here: set may be about to create it.
func listState(ctx context.Context, t target.Target) (keys []confedit.Key, exists bool, err error) {
	keys, err = keyfile.List(ctx, t)
	if err == nil {
		return keys, true, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	return nil, false, err
}

// nearKey is an existing key within two edits of one about to be created.
type nearKey struct {
	name string
	line int
	dist int
}

// closeKeys finds existing keys a typo away from key. Case is folded so
// API_KEY and api_key are recognized as the same intent.
func closeKeys(keys []confedit.Key, key string) []nearKey {
	upper := strings.ToUpper(key)
	asciiKey := isASCII(upper)
	var near []nearKey
	for _, k := range keys {
		if k.Name == key {
			continue
		}
		var d int
		if asciiKey && isASCII(k.Name) {
			d = editDistance(upper, k.Name, 2, true)
		} else {
			d = editDistance(upper, strings.ToUpper(k.Name), 0, false)
		}
		if d <= 2 {
			near = append(near, nearKey{name: k.Name, line: k.Line, dist: d})
		}
	}
	sort.Slice(near, func(i, j int) bool {
		if near[i].dist != near[j].dist {
			return near[i].dist < near[j].dist
		}
		return near[i].name < near[j].name
	})
	if len(near) > 3 {
		near = near[:3]
	}
	return near
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func upperASCII(b byte) byte {
	if b >= 'a' && b <= 'z' {
		return b - ('a' - 'A')
	}
	return b
}

// editDistance returns the Levenshtein distance between a and b. With fold,
// ASCII letters compare case-insensitively, so a caller needs no uppercased
// copy. limit > 0 bounds the work: the result is limit+1 as soon as the
// distance provably exceeds limit. The shorter string drives the DP row, so
// a long key compared to a short one stores only the short row's cells.
func editDistance(a, b string, limit int, fold bool) int {
	if len(a) < len(b) {
		a, b = b, a
	}
	if limit > 0 && len(a)-len(b) > limit {
		return limit + 1
	}
	if len(b) == 0 {
		return len(a)
	}
	var stack [128]int
	var prev, cur []int
	n := len(b) + 1
	if 2*n <= len(stack) {
		prev, cur = stack[:n], stack[n:2*n]
	} else {
		buf := make([]int, 2*n)
		prev, cur = buf[:n], buf[n:]
	}
	for j := range n {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		ai := a[i-1]
		if fold {
			ai = upperASCII(ai)
		}
		cur[0] = i
		rowMin := i
		for j := 1; j <= len(b); j++ {
			bj := b[j-1]
			if fold {
				bj = upperASCII(bj)
			}
			cost := 1
			if ai == bj {
				cost = 0
			}
			v := min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
			cur[j] = v
			if v < rowMin {
				rowMin = v
			}
		}
		if limit > 0 && rowMin > limit {
			return limit + 1
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}
