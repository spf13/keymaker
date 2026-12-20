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
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/keymaker/internal/limitedbuf"
)

// backupPrefix and backupStamp format backup names as
// FILE.bak-keymaker-<UTC timestamp>.
const (
	backupPrefix = ".bak-keymaker-"
	backupStamp  = "20060102T150405.000000000Z"

	// maxFileBytes bounds target and backup reads to prevent OOM on devices or
	// unexpectedly huge files.
	maxFileBytes = 10 << 20 // 10 MiB
	// maxDiagBytes bounds subprocess stderr capture.
	maxDiagBytes = 64 << 10 // 64 KiB
)

var redactedBytes = []byte("[redacted]")

var (
	// ErrAuth means ssh could not authenticate to the host.
	ErrAuth = errors.New("ssh authentication failed")
	// ErrUnreachable means ssh could not reach the host. It is worth a retry.
	ErrUnreachable = errors.New("host unreachable")
	// ErrBadTarget means the target spec cannot name a file.
	ErrBadTarget = errors.New("bad target")
	// ErrBadUnit means a systemd unit name has characters it cannot carry.
	ErrBadUnit = errors.New("bad unit name")
)

// waitDelay bounds how long a canceled subprocess may hold its pipes open.
const waitDelay = 5 * time.Second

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
		return Target{}, fmt.Errorf("%w: empty", ErrBadTarget)
	}
	if hasCtrl(spec) {
		return Target{}, fmt.Errorf("%w: path contains control characters", ErrBadTarget)
	}
	host, path, remote := splitRemote(spec)
	if !remote {
		return Target{path: spec}, nil
	}
	if err := ValidHost(host); err != nil {
		return Target{}, err
	}
	if path == "" {
		return Target{}, fmt.Errorf("%w: %q needs a path after ':'", ErrBadTarget, spec)
	}
	return Target{host: host, path: path}, nil
}

// New builds the target host:path from its parts. Unlike Parse it never
// guesses: a one-letter host stays a host (Parse would read it as a Windows
// drive letter), and the path may contain a colon.
func New(host, path string) (Target, error) {
	if err := ValidHost(host); err != nil {
		return Target{}, err
	}
	if path == "" {
		return Target{}, fmt.Errorf("%w: %q needs a path after ':'", ErrBadTarget, host)
	}
	if hasCtrl(path) {
		return Target{}, fmt.Errorf("%w: path contains control characters", ErrBadTarget)
	}
	return Target{host: host, path: path}, nil
}

func hasCtrl(s string) bool {
	for i := range len(s) {
		c := s[i]
		if c <= '\r' && (c == 0 || c == '\r' || c == '\n') {
			return true
		}
	}
	return false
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

// ValidHost reports whether host is a host ssh can be given. It accepts
// resolvable hostnames, user@host pairs and bracketed IPv6 literals, and
// rejects anything starting with '-' or carrying shell syntax that could
// reach ssh's own option parsing. A one-letter host stays a host (not a drive
// letter).
func ValidHost(host string) error {
	if !isValidHost(host) {
		return fmt.Errorf("%w: host %q", ErrBadTarget, host)
	}
	return nil
}

func isValidHost(host string) bool {
	if host == "" {
		return false
	}
	if at := strings.IndexByte(host, '@'); at >= 0 {
		if !isValidHostWord(host[:at]) {
			return false
		}
		host = host[at+1:]
	}
	if host == "" {
		return false
	}
	if host[0] == '[' {
		if len(host) < 3 || host[len(host)-1] != ']' {
			return false
		}
		for i := 1; i < len(host)-1; i++ {
			c := host[i]
			if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f') || c == ':' || c == '.') {
				return false
			}
		}
		return true
	}
	return isValidHostWord(host)
}

func isValidHostWord(s string) bool {
	if s == "" {
		return false
	}
	c := s[0]
	if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
		return false
	}
	for i := 1; i < len(s); i++ {
		c = s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

// unitRE accepts systemd unit names, rejecting leading '-' so unit names can
// never be parsed as systemctl flags.
var unitRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9@._:-]*$`)

// File is the content and mode of a target file.
type File struct {
	Data []byte
	Mode os.FileMode
}

func readLocal(path string) (File, error) {
	fi0, err := os.Stat(path)
	if err != nil {
		return File{}, fmt.Errorf("reading %s: %w", path, err)
	}
	if !fi0.Mode().IsRegular() {
		return File{}, fmt.Errorf("reading %s: not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return File{}, fmt.Errorf("reading %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return File{}, fmt.Errorf("stat %s: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return File{}, fmt.Errorf("reading %s: not a regular file", path)
	}
	if fi.Size() > maxFileBytes {
		return File{}, fmt.Errorf("reading %s: file exceeds maximum size (%d bytes)", path, maxFileBytes)
	}
	initCap := 64
	if s := fi.Size(); s > 0 && s <= maxFileBytes {
		initCap = int(s) + 1
	}
	data := make([]byte, 0, initCap)
	for {
		if len(data) == cap(data) {
			nextCap := cap(data) * 2
			if nextCap > maxFileBytes+1 {
				nextCap = maxFileBytes + 1
			}
			grown := make([]byte, len(data), nextCap)
			copy(grown, data)
			clear(data)
			data = grown
		}
		n, rerr := f.Read(data[len(data):cap(data)])
		data = data[:len(data)+n]
		if len(data) > maxFileBytes {
			clear(data)
			return File{}, fmt.Errorf("reading %s: file exceeds maximum size (%d bytes)", path, maxFileBytes)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			clear(data)
			return File{}, fmt.Errorf("reading %s: %w", path, rerr)
		}
	}
	return File{Data: data, Mode: fi.Mode().Perm()}, nil
}

// Read returns the target file's current bytes and permission bits.
func (t Target) Read(ctx context.Context) (File, error) {
	if err := ctx.Err(); err != nil {
		return File{}, err
	}
	if !t.Remote() {
		return readLocal(t.path)
	}
	data, err := t.ssh(ctx, "cat -- "+shPath(t.path))
	if err != nil {
		return File{}, err
	}
	mode, err := t.Mode(ctx)
	if err != nil {
		clear(data)
		return File{}, err
	}
	return File{Data: data, Mode: mode}, nil
}

// ReadData reads the target file's bytes without also fetching its mode: one
// ssh round trip instead of Read's two for callers that only parse content.
func (t Target) ReadData(ctx context.Context) ([]byte, error) {
	if !t.Remote() {
		f, err := readLocal(t.path)
		return f.Data, err
	}
	return t.ReadFile(ctx, t.path)
}

// ReadFile reads an arbitrary path on the target's host (used for backups).
func (t Target) ReadFile(ctx context.Context, path string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !t.Remote() {
		f, err := readLocal(path)
		if err != nil {
			return nil, err
		}
		return f.Data, nil
	}
	return t.ssh(ctx, "cat -- "+shPath(path))
}

// Mode returns the file's permission bits.
func (t Target) Mode(ctx context.Context) (os.FileMode, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if !t.Remote() {
		fi, err := os.Stat(t.path)
		if err != nil {
			return 0, fmt.Errorf("stat %s: %w", t.path, err)
		}
		if !fi.Mode().IsRegular() {
			return 0, fmt.Errorf("stat %s: not a regular file", t.path)
		}
		return fi.Mode().Perm(), nil
	}
	// GNU stat first, BSD/macOS stat second.
	out, err := t.ssh(ctx, "stat -c %a -- "+shPath(t.path)+" 2>/dev/null || stat -f %Lp "+shPath(t.path))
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
	return parseModeString(string(out))
}

func parseModeString(raw string) (os.FileMode, error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 6 {
		return 0, fmt.Errorf("bad mode output %q", s)
	}
	var m uint64
	for i := range len(s) {
		c := s[i]
		if c < '0' || c > '7' {
			return 0, fmt.Errorf("bad mode output %q", s)
		}
		m = m<<3 | uint64(c-'0')
	}
	return os.FileMode(m).Perm(), nil
}

// Write replaces the file's content. A zero mode keeps the current mode; a
// nonzero mode is applied. Remote writes use `cat > FILE`, which keeps the
// file's owner and inode; local writes go through a temp file and rename so a
// crash never truncates the secret file. Symlinks are resolved first so the
// file a link points at is the one rewritten.
func (t Target) Write(ctx context.Context, data []byte, mode os.FileMode) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !t.Remote() {
		return writeLocal(t.path, data, mode)
	}
	_, err := t.sshStdin(ctx, remoteWriteCmd(t.path, len(data), mode), data)
	return err
}

// remoteWriteCmd stages the new bytes in a mode-600 temp file next to path,
// checks that every byte arrived, and only then copies them over path with
// `cat >`, which keeps the file's owner and inode. A dropped connection
// therefore never truncates the live file: the network transfer finishes
// before the file is touched. The temp file is removed on every exit.
func remoteWriteCmd(path string, size int, mode os.FileMode) string {
	cmd := "umask 077; f=" + shPath(path) +
		`; t=$(mktemp "$(dirname -- "$f")/.keymaker.XXXXXX") || exit 1; trap 'rm -f -- "$t"' EXIT; ` +
		`cat > "$t" && [ "$(wc -c < "$t" | tr -d ' ')" = ` + strconv.Itoa(size) + ` ] && cat -- "$t" > "$f"`
	if mode != 0 {
		cmd += " && chmod " + strconv.FormatUint(uint64(mode.Perm()), 8) + ` -- "$f"`
	}
	return cmd
}

func writeLocal(path string, data []byte, mode os.FileMode) error {
	real := path
	lfi, lerr := os.Lstat(path)
	switch {
	case lerr == nil && lfi.Mode()&os.ModeSymlink != 0:
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			return fmt.Errorf("resolving symlink %s: %w", path, err)
		}
		real = resolved
		fi, err := os.Stat(real)
		if err != nil {
			return fmt.Errorf("stat %s: %w", real, err)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("replacing %s: symlink target is not a regular file", path)
		}
		if mode == 0 {
			mode = fi.Mode().Perm()
		}
	case lerr == nil:
		if !lfi.Mode().IsRegular() {
			return fmt.Errorf("replacing %s: not a regular file", path)
		}
		if mode == 0 {
			mode = lfi.Mode().Perm()
		}
	case errors.Is(lerr, fs.ErrNotExist):
		if mode == 0 {
			mode = 0o600
		}
	default:
		return fmt.Errorf("stat %s: %w", path, lerr)
	}

	dir := filepath.Dir(real)
	tmp, err := os.CreateTemp(dir, ".keymaker-*")
	if err != nil {
		return fmt.Errorf("creating temp file in %s: %w", dir, err)
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode.Perm()); err != nil {
		_ = tmp.Close()
		return err
	}
	preserveOwnerFile(tmp, real)
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, real); err != nil {
		return fmt.Errorf("replacing %s: %w", real, err)
	}
	return nil
}

// backupName is the backup path a write at time now would use.
func (t Target) backupName(now time.Time) string {
	return t.path + backupPrefix + now.UTC().Format(backupStamp)
}

// Backup writes data to a fresh FILE.bak-keymaker-<UTC timestamp> with mode 600.
// It never overwrites an existing backup: a collision with an existing name
// gets a -N suffix.
func (t Target) Backup(ctx context.Context, data []byte) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	base := t.backupName(time.Now())
	for i := range 100 {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		name := base
		if i > 0 {
			name = fmt.Sprintf("%s-%d", base, i)
		}
		if t.Remote() {
			// Existence is checked with a machine-readable test rather than
			// parsed shell error text, which differs per remote shell.
			out, err := t.ssh(ctx, "if [ -e "+shPath(name)+" ]; then echo y; fi")
			if err != nil {
				return "", fmt.Errorf("checking backup name %s: %w", name, err)
			}
			if strings.TrimSpace(string(out)) == "y" {
				continue
			}
			// set -C stays as the backstop against a concurrent writer;
			// umask 077 pins mode 600.
			if _, err := t.sshStdin(ctx, "set -C; umask 077; cat > "+shPath(name), data); err != nil {
				return "", fmt.Errorf("writing backup %s: %w", name, err)
			}
			return name, nil
		}
		if err := writeBackupLocal(name, data); err != nil {
			if errors.Is(err, fs.ErrExist) {
				continue
			}
			return "", fmt.Errorf("writing backup %s: %w", name, err)
		}
		return name, nil
	}
	return "", errors.New("could not find a free backup name")
}

// writeBackupLocal writes a mode-600 backup atomically without overwriting an
// existing file or following a symlink at path. Staging through a temp file
// and hardlinking ensures concurrent readers never observe a half-written
// backup; filesystems without hardlinks fall back to O_CREAT|O_EXCL.
func writeBackupLocal(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".keymaker-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	err = os.Link(tmpName, path)
	if err == nil {
		return nil
	}
	if errors.Is(err, fs.ErrExist) {
		return err
	}
	// Some filesystems (e.g. FAT, certain FUSE mounts) do not support hard
	// links; fall back to O_CREATE|O_EXCL which still never overwrites or
	// follows a final-component symlink.
	return writeFileExcl(path, data)
}

func writeFileExcl(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

// Backups lists the target's backups, oldest first.
func (t Target) Backups(ctx context.Context) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pattern := t.path + backupPrefix
	if !t.Remote() {
		dir := filepath.Dir(t.path)
		prefix := filepath.Base(t.path) + backupPrefix
		entries, err := os.ReadDir(dir)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil, nil
			}
			return nil, err
		}
		var names []string
		for _, e := range entries {
			name := e.Name()
			if strings.HasPrefix(name, prefix) && len(name) > len(prefix) {
				names = append(names, filepath.Join(dir, name))
			}
		}
		return names, nil
	}
	// A home-relative target lists from $HOME so the names come back in the
	// same "~/" form the target uses.
	cmd := "ls -1d -- " + shPath(pattern) + "* 2>/dev/null || true"
	if rest, ok := strings.CutPrefix(pattern, "~/"); ok {
		cmd = `cd "$HOME" && ls -1d -- ` + shPath(rest) + "* 2>/dev/null || true"
	}
	out, err := t.ssh(ctx, cmd)
	if err != nil {
		return nil, err
	}
	// The listing's form depends on the pattern: absolute names for an
	// absolute pattern, home-relative names for a "~/" pattern, and plain
	// relative names for a relative one (ssh starts in the remote home).
	homeRelative := strings.HasPrefix(pattern, "~/")
	var names []string
	for _, name := range strings.Split(string(out), "\n") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if homeRelative && !strings.HasPrefix(name, "/") && !strings.HasPrefix(name, "~") {
			name = "~/" + name
		}
		if strings.HasPrefix(name, pattern) && len(name) > len(pattern) {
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
		return "", fmt.Errorf("%w: %q", ErrBadUnit, unit)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !t.Remote() {
		restart := exec.CommandContext(ctx, "systemctl", "restart", "--", unit)
		restart.WaitDelay = waitDelay
		if out, err := restart.CombinedOutput(); err != nil {
			return "", fmt.Errorf("systemctl restart %s: %w: %s", unit, err, strings.TrimSpace(string(out)))
		}
		active := exec.CommandContext(ctx, "systemctl", "is-active", "--", unit)
		active.WaitDelay = waitDelay
		out, err := active.Output()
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
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("ssh %s: %w", t.host, err)
	}
	cmd := exec.CommandContext(ctx, "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "--", t.host, remote)
	cmd.WaitDelay = waitDelay
	stdout := limitedbuf.New(maxFileBytes + 1)
	stderr := limitedbuf.New(maxDiagBytes)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if data != nil {
		cmd.Stdin = bytes.NewReader(data)
	}
	if err := cmd.Run(); err != nil {
		stdout.Clear()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("ssh %s: %w", t.host, ctxErr)
		}
		diag := scrubRemoteDiag(stderr.Bytes(), data)
		return nil, fmt.Errorf("ssh %s: %w: %s", t.host, classifySSH(err, diag), diag)
	}
	if stdout.Truncated() || len(stdout.Bytes()) > maxFileBytes {
		stdout.Clear()
		return nil, fmt.Errorf("ssh %s: remote output exceeds maximum size (%d bytes)", t.host, maxFileBytes)
	}
	out := bytes.Clone(stdout.Bytes())
	stdout.Clear()
	return out, nil
}

// classifySSH maps an ssh failure to a sentinel the CLI turns into an exit
// code. ssh itself exits 255 on connection and authentication failures;
// any other status is the remote command's own.
func classifySSH(err error, diag string) error {
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		// ssh could not even start (not installed, not on PATH).
		return err
	}
	if exit.ExitCode() == 255 {
		if strings.Contains(diag, "Permission denied") || strings.Contains(diag, "Host key verification failed") {
			return ErrAuth
		}
		return ErrUnreachable
	}
	switch {
	case strings.Contains(diag, "No such file or directory"):
		return fs.ErrNotExist
	case strings.Contains(diag, "Permission denied"), strings.Contains(diag, "Operation not permitted"):
		return fs.ErrPermission
	}
	return err
}

// scrubRemoteDiag strips the piped file content from ssh diagnostics before
// they reach an error message: a chatty remote must not be able to echo the
// secret back through keymaker's own output.
func scrubRemoteDiag(stderr, data []byte) string {
	if len(stderr) == 0 {
		return ""
	}
	if len(data) == 0 {
		return strings.TrimSpace(string(stderr))
	}
	buf := stderr
	var present [256]bool
	for _, b := range buf {
		present[b] = true
	}
	redactedMarked := false
	markRedacted := func() {
		if !redactedMarked {
			redactedMarked = true
			for _, b := range redactedBytes {
				present[b] = true
			}
		}
	}
	// Scrub the whole piped file first.
	if mayContain(&present, buf, data) && bytes.Contains(buf, data) {
		buf = bytes.ReplaceAll(buf, data, redactedBytes)
		markRedacted()
	}
	var stack1, stack2 [64]byte
	escBuf1 := stack1[:0]
	escBuf2 := stack2[:0]
	defer func() {
		clear(stack1[:])
		clear(stack2[:])
		if cap(escBuf1) > len(stack1) {
			clear(escBuf1[:cap(escBuf1)])
		}
		if cap(escBuf2) > len(stack2) {
			clear(escBuf2[:cap(escBuf2)])
		}
	}()
	// Scrub each line (with and without CRLF) and any non-trivial assignment
	// value so a remote that echoes a single line or bare value is covered.
	rest := data
	for len(rest) > 0 {
		nl := bytes.IndexByte(rest, '\n')
		var line []byte
		if nl < 0 {
			line = rest
			rest = nil
		} else {
			line = rest[:nl]
			rest = rest[nl+1:]
		}
		trimmed := line
		if len(trimmed) > 0 && trimmed[len(trimmed)-1] == '\r' {
			trimmed = trimmed[:len(trimmed)-1]
		}
		if mayContain(&present, buf, trimmed) && bytes.Contains(buf, trimmed) {
			buf = bytes.ReplaceAll(buf, trimmed, redactedBytes)
			markRedacted()
		}
		if val := extractSecretFragment(trimmed); len(val) >= 4 {
			if mayContain(&present, buf, val) && bytes.Contains(buf, val) {
				buf = bytes.ReplaceAll(buf, val, redactedBytes)
				markRedacted()
			}
			if bytes.IndexByte(val, '\\') >= 0 && (bytes.Contains(val, escQuote) || bytes.Contains(val, escSlash)) {
				escBuf1 = replacePairInto(escBuf1[:0], val, '"')
				escBuf2 = replacePairInto(escBuf2[:0], escBuf1, '\\')
				if len(escBuf2) >= 4 && mayContain(&present, buf, escBuf2) && bytes.Contains(buf, escBuf2) {
					buf = bytes.ReplaceAll(buf, escBuf2, redactedBytes)
					markRedacted()
				}
			}
		}
	}
	return strings.TrimSpace(string(buf))
}

// mayContain is a sound pre-filter: false guarantees bytes.Contains(buf, needle)
// is false, assuming present marks every byte value occurring in buf.
func mayContain(present *[256]bool, buf, needle []byte) bool {
	n := len(needle)
	return n > 0 && n <= len(buf) && present[needle[0]] && present[needle[n-1]] && present[needle[n/2]]
}

var (
	escQuote = []byte(`\"`)
	escSlash = []byte(`\\`)
)

// replacePairInto writes src into dst[:0] with every non-overlapping
// occurrence of backslash+target replaced by target. If dst lacks capacity for
// len(src), its previous backing array is cleared before allocating a new one.
func replacePairInto(dst, src []byte, target byte) []byte {
	if cap(dst) < len(src) {
		clear(dst[:cap(dst)])
		dst = make([]byte, 0, len(src))
	} else {
		dst = dst[:0]
	}
	for i := 0; i < len(src); i++ {
		if src[i] == '\\' && i+1 < len(src) && src[i+1] == target {
			dst = append(dst, target)
			i++
			continue
		}
		dst = append(dst, src[i])
	}
	return dst
}

// extractSecretFragment extracts the value portion from a config assignment
// line (dotenv, export, or systemd Environment=) so bare echoed secrets are
// also scrubbed from remote stderr.
func extractSecretFragment(line []byte) []byte {
	s := line
	if bytes.HasPrefix(s, []byte("Environment=")) {
		s = s[len("Environment="):]
		if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') {
			q := s[0]
			if end := findClosingQuote(s, q); end > 0 {
				s = s[1:end]
			}
		}
	}
	eq := bytes.IndexByte(s, '=')
	if eq <= 0 || eq+1 >= len(s) {
		return nil
	}
	rhs := s[eq+1:]
	if len(rhs) >= 2 && (rhs[0] == '"' || rhs[0] == '\'') {
		if end := findClosingQuote(rhs, rhs[0]); end > 0 {
			return rhs[1:end]
		}
	}
	for i := 1; i < len(rhs); i++ {
		if rhs[i] == '#' && (rhs[i-1] == ' ' || rhs[i-1] == '\t') {
			rhs = rhs[:i]
			break
		}
	}
	return bytes.TrimRight(rhs, " \t")
}

func findClosingQuote(s []byte, q byte) int {
	for i := 1; i < len(s); i++ {
		if s[i] == '\\' && q == '"' {
			i++
			continue
		}
		if s[i] == q {
			return i
		}
	}
	return -1
}

// shQuote single-quotes s for a POSIX shell.
func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// shPath quotes a remote path for the shell and expands a leading "~" from
// the remote user's HOME. Single quotes suppress tilde expansion, so the
// expansion is written as "$HOME"/ before the quoted remainder.
func shPath(p string) string {
	switch {
	case p == "~":
		return `"$HOME"`
	case strings.HasPrefix(p, "~/"):
		return `"$HOME"/` + shQuote(p[2:])
	}
	return shQuote(p)
}
