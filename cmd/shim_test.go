package cmd_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/keymaker/cmd"
)

// The test binary re-execs itself to play the parts of the tools keymaker shells
// out to (ssh, op, the clipboard helpers) and to run the real CLI under a
// pty. TestMain dispatches on envRole before running any test.

const (
	envRole      = "KEYMAKER_TEST_ROLE"
	roleShim     = "shim"
	roleCLI      = "cli"
	envShimLog   = "KEYMAKER_TEST_SHIM_LOG"
	envRemoteDir = "KEYMAKER_TEST_REMOTE_DIR"
	envOpValue   = "KEYMAKER_TEST_OP_VALUE"
	envOpItem    = "KEYMAKER_TEST_OP_ITEM"
	envOpEditOut = "KEYMAKER_TEST_OP_EDIT_OUT"
	envClipOut   = "KEYMAKER_TEST_CLIP_OUT"
	envCLIArgs   = "KEYMAKER_TEST_ARGS"
	envSSHFail   = "KEYMAKER_TEST_SSH_FAIL"
)

// remoteWriteRE matches target.remoteWriteCmd: path, byte count, mode.
var remoteWriteRE = regexp.MustCompile(`^umask 077; f=('(?:[^']|'\\'')*'); t=\$\(mktemp .* = ([0-9]+) \] && cat -- "\$t" > "\$f"(?: && chmod ([0-7]+) -- "\$f")?$`)

// shimCall is one recorded invocation of a fake tool.
type shimCall struct {
	Kind    string   `json:"kind"`
	Argv    []string `json:"argv"`
	Cmdline []byte   `json:"cmdline,omitempty"` // raw /proc/self/cmdline, on Linux
}

func TestMain(m *testing.M) {
	switch os.Getenv(envRole) {
	case roleShim:
		os.Exit(runShim())
	case roleCLI:
		os.Exit(runCLIProcess())
	}
	os.Exit(m.Run())
}

// runCLIProcess is main() for the pty tests: same signal handling, same
// entry point.
func runCLIProcess() int {
	ctx, stop := cmd.SignalContext(context.Background())
	defer stop()
	return cmd.Run(ctx, strings.Fields(os.Getenv(envCLIArgs)), os.Stdin, os.Stdout, os.Stderr)
}

func runShim() int {
	base := strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe")
	argv := os.Args[1:]
	logShimCall(base, argv)
	switch base {
	case "ssh":
		return shimSSH(argv)
	case "op":
		return shimOp(argv)
	case "pbcopy", "wl-copy", "xclip", "clip":
		return shimClip()
	}
	_, _ = fmt.Fprintf(os.Stderr, "keymaker test shim %q: unexpected invocation\n", base)
	return 70
}

func logShimCall(kind string, argv []string) {
	call := shimCall{Kind: kind, Argv: argv}
	if runtime.GOOS == "linux" {
		if b, err := os.ReadFile("/proc/self/cmdline"); err == nil {
			call.Cmdline = b
		}
	}
	f, err := os.OpenFile(os.Getenv(envShimLog), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	_ = json.NewEncoder(f).Encode(call)
}

// remoteToLocal maps a remote absolute path onto the fake host's root dir.
func remoteToLocal(path string) string {
	return filepath.Join(os.Getenv(envRemoteDir), filepath.FromSlash(strings.TrimPrefix(path, "/")))
}

// localToRemote is the inverse, producing the remote-style path the caller
// expects in ls output.
func localToRemote(local string) string {
	root := os.Getenv(envRemoteDir)
	return "/" + filepath.ToSlash(strings.TrimPrefix(strings.TrimPrefix(local, root), string(filepath.Separator)))
}

// unshQuote undoes the single-quoting target.shQuote produces.
func unshQuote(s string) string {
	if len(s) < 2 || s[0] != '\'' || s[len(s)-1] != '\'' {
		return s
	}
	return strings.ReplaceAll(s[1:len(s)-1], `'\''`, `'`)
}

func shimSSH(argv []string) int {
	if len(argv) < 2 {
		return 64
	}
	switch os.Getenv(envSSHFail) {
	case "auth":
		_, _ = fmt.Fprintln(os.Stderr, "user@fakehost: Permission denied (publickey).")
		return 255
	case "unreachable":
		_, _ = fmt.Fprintln(os.Stderr, "ssh: connect to host fakehost port 22: Connection refused")
		return 255
	}
	remote := argv[len(argv)-1]
	switch {
	case strings.HasPrefix(remote, "if [ -e ") && strings.HasSuffix(remote, " ]; then echo y; fi"):
		// Mirrors a real remote shell: prints y only when the file exists,
		// and always exits 0.
		name := unshQuote(strings.TrimSuffix(strings.TrimPrefix(remote, "if [ -e "), " ]; then echo y; fi"))
		if _, err := os.Stat(remoteToLocal(name)); err == nil {
			_, _ = fmt.Fprintln(os.Stdout, "y")
		}
		return 0
	case strings.HasPrefix(remote, "cat -- "):
		name := unshQuote(strings.TrimPrefix(remote, "cat -- "))
		data, err := os.ReadFile(remoteToLocal(name))
		if err != nil {
			// Speak POSIX cat's own words, which keymaker classifies.
			switch {
			case os.IsNotExist(err):
				_, _ = fmt.Fprintf(os.Stderr, "cat: %s: No such file or directory\n", name)
			case os.IsPermission(err):
				_, _ = fmt.Fprintf(os.Stderr, "cat: %s: Permission denied\n", name)
			default:
				_, _ = fmt.Fprintln(os.Stderr, "cat:", err)
			}
			return 1
		}
		_, _ = os.Stdout.Write(data)
		return 0

	case strings.HasPrefix(remote, "set -C; umask 077; cat > "):
		target := remoteToLocal(unshQuote(strings.TrimPrefix(remote, "set -C; umask 077; cat > ")))
		data, err := io.ReadAll(os.Stdin)
		if err != nil {
			return 1
		}
		f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			_, _ = fmt.Fprintln(os.Stderr, "backup:", err)
			return 1
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			return 1
		}
		return exitOnErr(f.Close())

	case remoteWriteRE.MatchString(remote):
		// The staged write: stdin goes to a temp file, its size is checked,
		// then it is copied over the target.
		m := remoteWriteRE.FindStringSubmatch(remote)
		data, err := io.ReadAll(os.Stdin)
		if err != nil {
			return 1
		}
		switch os.Getenv("KEYMAKER_TEST_ECHO_STDERR") {
		case "1":
			// A misbehaving remote that echoes its stdin back on stderr:
			// keymaker must scrub it before printing any error.
			_, _ = os.Stderr.Write(data)
			return 1
		case "line":
			// A remote that echoes only the line carrying the secret.
			for _, line := range bytes.Split(data, []byte("\n")) {
				if bytes.HasPrefix(line, []byte("KEY=")) {
					_, _ = os.Stderr.Write(line)
				}
			}
			return 1
		case "short":
			// The connection dropped mid-transfer: the size check fails and
			// the live file must not be touched.
			data = data[:len(data)/2]
		}
		if want, _ := strconv.Atoi(m[2]); want != len(data) {
			return 1
		}
		target := remoteToLocal(unshQuote(m[1]))
		f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			_, _ = fmt.Fprintln(os.Stderr, "write:", err)
			return 1
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			return 1
		}
		if err := f.Close(); err != nil {
			return 1
		}
		if m[3] != "" {
			var mode uint64
			if _, err := fmt.Sscanf(m[3], "%o", &mode); err != nil {
				return 1
			}
			if err := os.Chmod(target, os.FileMode(mode)); err != nil {
				return 1
			}
		}
		return 0

	case strings.HasPrefix(remote, "stat -c %a -- "):
		quoted, _, _ := strings.Cut(strings.TrimPrefix(remote, "stat -c %a -- "), " 2>/dev/null || stat -f %Lp ")
		path := unshQuote(quoted)
		fi, err := os.Stat(remoteToLocal(path))
		if err != nil {
			return 1
		}
		_, _ = fmt.Fprintf(os.Stdout, "%o\n", fi.Mode().Perm())
		return 0

	case strings.HasPrefix(remote, "ls -1d -- "):
		lsArg, _, _ := strings.Cut(strings.TrimPrefix(remote, "ls -1d -- "), " || true")
		pattern := unshQuote(strings.TrimSuffix(lsArg, "* 2>/dev/null"))
		entries, err := os.ReadDir(filepath.Dir(remoteToLocal(pattern)))
		if err != nil {
			return 1
		}
		base := filepath.Base(pattern)
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), base) {
				_, _ = fmt.Fprintln(os.Stdout, localToRemote(filepath.Join(filepath.Dir(remoteToLocal(pattern)), e.Name())))
			}
		}
		return 0

	case strings.HasPrefix(remote, "systemctl restart "):
		_, _ = fmt.Fprintln(os.Stdout, "active")
		return 0
	}
	_, _ = fmt.Fprintf(os.Stderr, "keymaker ssh shim: unknown command %q\n", remote)
	return 64
}

func shimOp(argv []string) int {
	switch {
	case len(argv) == 2 && argv[0] == "read":
		_, _ = fmt.Fprintln(os.Stdout, os.Getenv(envOpValue))
		return 0
	case len(argv) >= 2 && argv[0] == "item" && argv[1] == "get":
		data, err := os.ReadFile(os.Getenv(envOpItem))
		if err != nil {
			_, _ = fmt.Fprintln(os.Stderr, "op item get:", err)
			return 1
		}
		_, _ = os.Stdout.Write(data)
		return 0
	case len(argv) >= 2 && argv[0] == "item" && argv[1] == "edit":
		data, err := io.ReadAll(os.Stdin)
		if err != nil {
			return 1
		}
		return exitOnErr(os.WriteFile(os.Getenv(envOpEditOut), data, 0o600))
	}
	_, _ = fmt.Fprintf(os.Stderr, "keymaker op shim: unknown invocation %q\n", argv)
	return 64
}

func shimClip() int {
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		return 1
	}
	f, err := os.OpenFile(os.Getenv(envClipOut), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return 1
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return 1
	}
	return exitOnErr(f.Close())
}

func exitOnErr(err error) int {
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}
