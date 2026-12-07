// Package target reads and writes the config file a secret belongs to, either
// at a local path or on a POSIX host reached over ssh. The secret always
// travels over a pipe: it is never placed in a child process's argv or
// environment, locally or remotely.
package target

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/rotkey/secret"
)

// backupPrefix and backupStamp format backup names as
// FILE.bak-rotkey-<UTC timestamp>.
const (
	backupPrefix = ".bak-rotkey-"
	backupStamp  = "20060102T150405.000000000Z"
)

// Target is a config file: a local path, or host:path for a file on a POSIX
// host reached with the system ssh.
type Target struct {
	host string
	path string
}

// Parse turns a target spec into a Target. A single-letter prefix before the
// colon is a Windows drive, not a host: C:\secrets.env stays local.
func Parse(spec string) (Target, error) {
	if spec == "" {
		return Target{}, errors.New("empty target")
	}
	host, path, remote := splitRemote(spec)
	if !remote {
		return Target{path: spec}, nil
	}
	if err := validHost(host); err != nil {
		return Target{}, err
	}
	if path == "" {
		return Target{}, errors.New("remote target needs a path after ':'")
	}
	return Target{host: host, path: path}, nil
}

// Host returns the ssh host, or "" for a local file.
func (t Target) Host() string { return t.host }

// Path returns the file path.
func (t Target) Path() string { return t.path }

// Remote reports whether the target is on another host.
func (t Target) Remote() bool { return t.host != "" }

// String returns the target as the user wrote it.
func (t Target) String() string {
	if t.host == "" {
		return t.path
	}
	return t.host + ":" + t.path
}

func splitRemote(spec string) (host, path string, remote bool) {
	i := strings.IndexByte(spec, ':')
	if i < 0 {
		return "", "", false
	}
	// A bracketed IPv6 literal (optionally user@[::1]) owns the first
	// colon; look for it before the plain host split.
	if j := strings.IndexByte(spec[:i], '['); j >= 0 {
		if k := strings.IndexByte(spec, ']'); k > j && k+1 < len(spec) && spec[k+1] == ':' {
			return spec[:k+1], spec[k+2:], true
		}
		return "", "", false
	}
	host, path = spec[:i], spec[i+1:]
	if len(host) == 1 && (host[0] >= 'A' && host[0] <= 'Z' || host[0] >= 'a' && host[0] <= 'z') {
		// C:\x or C:/x: a Windows drive path, not a host.
		return "", "", false
	}
	return host, path, true
}

// hostRE accepts resolvable hostnames, user@host pairs and bracketed IPv6
// literals, and rejects anything that could change how ssh itself parses its
// command line.
var hostRE = regexp.MustCompile(`^(?:[A-Za-z0-9_][A-Za-z0-9_.@-]*@\[[0-9A-Fa-f:.]+\]|\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9_][A-Za-z0-9_.@-]*)$`)

func validHost(host string) error {
	if !hostRE.MatchString(host) {
		return fmt.Errorf("bad host %q in target", host)
	}
	return nil
}

// unitRE accepts systemd unit names.
var unitRE = regexp.MustCompile(`^[A-Za-z0-9@._:-]+$`)

// File is the content and mode of a target file.
type File struct {
	Data []byte
	Mode os.FileMode
}

func readLocal(path string) (File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return File{}, fmt.Errorf("reading %s: %w", path, err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		return File{}, fmt.Errorf("stat %s: %w", path, err)
	}
	return File{Data: data, Mode: fi.Mode().Perm()}, nil
}

// Read returns the target file's current bytes and permission bits.
func (t Target) Read(ctx context.Context) (File, error) {
	if !t.Remote() {
		return readLocal(t.path)
	}
	data, err := t.ssh(ctx, "cat -- "+shQuote(t.path))
	if err != nil {
		return File{}, err
	}
	mode, err := t.Mode(ctx)
	if err != nil {
		return File{}, err
	}
	return File{Data: data, Mode: mode}, nil
}

// ReadFile reads an arbitrary path on the target's host (used for backups).
func (t Target) ReadFile(ctx context.Context, path string) ([]byte, error) {
	if !t.Remote() {
		return os.ReadFile(path)
	}
	return t.ssh(ctx, "cat -- "+shQuote(path))
}

// Mode returns the file's permission bits.
func (t Target) Mode(ctx context.Context) (os.FileMode, error) {
	if !t.Remote() {
		fi, err := os.Stat(t.path)
		if err != nil {
			return 0, fmt.Errorf("stat %s: %w", t.path, err)
		}
		return fi.Mode().Perm(), nil
	}
	// GNU stat first, BSD/macOS stat second.
	out, err := t.ssh(ctx, "stat -c %a -- "+shQuote(t.path)+" 2>/dev/null || stat -f %Lp "+shQuote(t.path))
	if err != nil {
		return 0, err
	}
	mode, err := parseMode(out)
	if err != nil {
		return 0, fmt.Errorf("reading mode of %s: %w", t.path, err)
	}
	return mode, nil
}

func parseMode(out []byte) (os.FileMode, error) {
	s := strings.TrimSpace(string(out))
	if len(s) > 4 {
		s = s[len(s)-4:]
	}
	m, err := strconv.ParseUint(s, 8, 32)
	if err != nil {
		return 0, fmt.Errorf("bad mode output %q", strings.TrimSpace(string(out)))
	}
	return os.FileMode(m), nil
}

// Write replaces the file's content. A zero mode keeps the current mode; a
// nonzero mode is applied. Remote writes use `cat > FILE`, which keeps the
// file's owner and inode; local writes go through a temp file and rename so a
// crash never truncates the secret file. Symlinks are resolved first so the
// file a link points at is the one rewritten.
func (t Target) Write(ctx context.Context, data []byte, mode os.FileMode) error {
	if !t.Remote() {
		return writeLocal(t.path, data, mode)
	}
	cmd := "cat > " + shQuote(t.path)
	if mode != 0 {
		cmd += " && chmod " + strconv.FormatUint(uint64(mode.Perm()), 8) + " " + shQuote(t.path)
	}
	_, err := t.sshStdin(ctx, cmd, data)
	return err
}

func writeLocal(path string, data []byte, mode os.FileMode) error {
	real := path
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		real = resolved
	}
	dir := filepath.Dir(real)
	tmp, err := os.CreateTemp(dir, ".rotkey-*")
	if err != nil {
		return fmt.Errorf("creating temp file in %s: %w", dir, err)
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if mode == 0 {
		if fi, err := os.Stat(real); err == nil {
			mode = fi.Mode().Perm()
		} else {
			mode = 0o600
		}
	}
	if err := os.Chmod(name, mode); err != nil {
		return err
	}
	preserveOwner(name, real)
	if err := os.Rename(name, real); err != nil {
		return fmt.Errorf("replacing %s: %w", real, err)
	}
	return nil
}

// backupName is the backup path a write at time now would use.
func (t Target) backupName(now time.Time) string {
	return t.path + backupPrefix + now.UTC().Format(backupStamp)
}

// Backup writes data to a fresh FILE.bak-rotkey-<UTC timestamp> with mode 600.
// It never overwrites an existing backup: a collision with an existing name
// gets a -N suffix.
func (t Target) Backup(ctx context.Context, data []byte) (string, error) {
	base := t.backupName(time.Now())
	for i := range 100 {
		name := base
		if i > 0 {
			name = fmt.Sprintf("%s-%d", base, i)
		}
		if t.Remote() {
			// Existence is checked with a machine-readable test rather than
			// parsed shell error text, which differs per remote shell.
			out, err := t.ssh(ctx, "if [ -e "+shQuote(name)+" ]; then echo y; fi")
			if err != nil {
				return "", fmt.Errorf("checking backup name %s: %w", name, err)
			}
			if strings.TrimSpace(string(out)) == "y" {
				continue
			}
			// set -C stays as the backstop against a concurrent writer;
			// umask 077 pins mode 600.
			if _, err := t.sshStdin(ctx, "set -C; umask 077; cat > "+shQuote(name), data); err != nil {
				return "", fmt.Errorf("writing backup %s: %w", name, err)
			}
			return name, nil
		}
		if err := writeFileExcl(name, data); err != nil {
			if os.IsExist(err) {
				continue
			}
			return "", fmt.Errorf("writing backup %s: %w", name, err)
		}
		return name, nil
	}
	return "", errors.New("could not find a free backup name")
}

func writeFileExcl(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Backups lists the target's backups, oldest first.
func (t Target) Backups(ctx context.Context) ([]string, error) {
	pattern := t.path + backupPrefix
	if !t.Remote() {
		return filepath.Glob(pattern + "*")
	}
	out, err := t.ssh(ctx, "ls -1d -- "+shQuote(pattern)+"* 2>/dev/null || true")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, name := range strings.Split(string(out), "\n") {
		if name = strings.TrimSpace(name); strings.HasPrefix(name, pattern) && len(name) > len(pattern) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names, nil
}

// Restart restarts a systemd unit on the target's host and returns the
// output of systemctl is-active.
func (t Target) Restart(ctx context.Context, unit string) (string, error) {
	if !unitRE.MatchString(unit) {
		return "", fmt.Errorf("bad unit name %q", unit)
	}
	if !t.Remote() {
		if out, err := exec.CommandContext(ctx, "systemctl", "restart", unit).CombinedOutput(); err != nil {
			return "", fmt.Errorf("systemctl restart %s: %w: %s", unit, err, strings.TrimSpace(string(out)))
		}
		out, err := exec.CommandContext(ctx, "systemctl", "is-active", unit).Output()
		if err != nil && len(out) == 0 {
			return "", fmt.Errorf("systemctl is-active %s: %w", unit, err)
		}
		return strings.TrimSpace(string(out)), nil
	}
	out, err := t.ssh(ctx, "systemctl restart "+unit+" && systemctl is-active "+unit)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// ssh runs a remote command and returns stdout. The command string carries
// only paths and unit names; the secret never travels this way.
func (t Target) ssh(ctx context.Context, remote string) ([]byte, error) {
	return t.sshStdin(ctx, remote, nil)
}

func (t Target) sshStdin(ctx context.Context, remote string, data []byte) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", t.host, remote)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if data != nil {
		cmd.Stdin = bytes.NewReader(data)
	}
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("ssh %s: %w: %s", t.host, err, scrubRemoteDiag(stderr.Bytes(), data))
	}
	return stdout.Bytes(), nil
}

// scrubRemoteDiag strips the piped file content from ssh diagnostics before
// they reach an error message: a chatty remote must not be able to echo the
// secret back through rotkey's own output.
func scrubRemoteDiag(stderr, data []byte) string {
	// The whole piped file, then each line of it, so a remote that echoes
	// back only a fragment (say the KEY=value line) is covered too.
	s := secret.Scrub(stderr, secret.New(string(data)))
	for _, line := range strings.Split(string(data), "\n") {
		if line != "" {
			s = strings.ReplaceAll(s, line, "[redacted]")
		}
	}
	return strings.TrimSpace(s)
}

// shQuote single-quotes s for a POSIX shell.
func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
