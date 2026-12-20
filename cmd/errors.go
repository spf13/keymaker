package cmd

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/spf13/keymaker/confedit"
	"github.com/spf13/keymaker/config"
	"github.com/spf13/keymaker/secret"
	"github.com/spf13/keymaker/target"
)

// Exit codes. They are part of keymaker's API: scripts and agents branch on
// them, so they never change meaning within a major version.
const (
	ExitOK         = 0   // success, preview, unchanged, empty list
	ExitFailure    = 1   // runtime or upstream failure
	ExitUsage      = 2   // bad flags or arguments, or missing input without a terminal
	ExitAuth       = 3   // authentication or permission failure
	ExitNotFound   = 4   // file, key, or 1Password item not found
	ExitConflict   = 5   // conflict or failed precondition
	ExitInterrupt  = 130 // SIGINT
	ExitTerminated = 143 // SIGTERM
)

// Error is a failure the CLI reports: what failed (Message), the exact next
// step (Run), and whether retrying can help. Under --json it is rendered as
// {"error":{...}} on stderr.
type Error struct {
	Code      string `json:"code"`
	ExitCode  int    `json:"exit_code"`
	Message   string `json:"message"`
	Run       string `json:"run,omitempty"`
	Retryable bool   `json:"retryable"`
	err       error
}

func (e *Error) Error() string { return e.Message }
func (e *Error) Unwrap() error { return e.err }

func usageError(c *cobra.Command, err error) *Error {
	return &Error{
		Code:     "USAGE",
		ExitCode: ExitUsage,
		Message:  err.Error(),
		Run:      c.CommandPath() + " --help",
		err:      err,
	}
}

// leafArgs rejects arguments on a command that takes none. Unlike
// cobra.NoArgs it says "argument", not "command": a leaf has no
// subcommands, so an extra word is an extra argument.
func leafArgs(c *cobra.Command, args []string) error {
	if len(args) == 0 {
		return nil
	}
	return fmt.Errorf("%s takes no arguments, got %q", c.CommandPath(), args[0])
}

// classify turns any error into an *Error. c is the command that ran; it
// supplies the command path and the --file value for next-step hints.
func classify(g *globals, c *cobra.Command, err error) *Error {
	if e, ok := errors.AsType[*Error](err); ok {
		return e
	}
	msg := err.Error()
	e := &Error{Code: "FAILED", ExitCode: ExitFailure, Message: msg, err: err}
	key, file := hintArgs(g, c)

	if se, ok := errors.AsType[SignalError](err); ok {
		e.Code, e.ExitCode, e.Retryable = "INTERRUPTED", se.ExitCode(), true
		e.Message = "interrupted; nothing further was written"
		return e
	}

	switch {
	case errors.Is(err, context.DeadlineExceeded):
		e.Code, e.Retryable = "TIMEOUT", true
		if e.Message == context.DeadlineExceeded.Error() {
			e.Message = "gave up after --timeout"
		}
		e.Run = "rerun with a longer --timeout, e.g. --timeout 5m"

	// Usage: the invocation itself is wrong.
	case errors.Is(err, secret.ErrNoTerminal):
		e.Code, e.ExitCode = "INPUT_REQUIRED", ExitUsage
		e.Message = "no value given and no terminal to prompt on"
		e.Run = fmt.Sprintf("pipe it in: printf '%%s' \"$VALUE\" | %s %s%s --from -   (or --from op://vault/item/field, or --from random)", c.CommandPath(), key, fileArg(file))
	case errors.Is(err, secret.ErrEmpty):
		e.Code, e.ExitCode = "EMPTY_VALUE", ExitUsage
		e.Run = "supply a non-empty value; keymaker never blanks a key"
	case errors.Is(err, secret.ErrBadSpec), errors.Is(err, target.ErrBadTarget), errors.Is(err, config.ErrInvalid),
		errors.Is(err, target.ErrBadUnit), errors.Is(err, target.ErrBadPattern),
		errors.Is(err, confedit.ErrInvalidKey):
		e.Code, e.ExitCode = "USAGE", ExitUsage
		e.Run = c.CommandPath() + " --help"

	// Auth and permission.
	case errors.Is(err, target.ErrAuth):
		e.Code, e.ExitCode = "SSH_AUTH", ExitAuth
		e.Run = fmt.Sprintf("check key-based ssh access: ssh -o BatchMode=yes %s true", hostOf(file))
	case errors.Is(err, secret.ErrOpAuth):
		e.Code, e.ExitCode = "OP_AUTH", ExitAuth
		e.Run = "sign in to 1Password: eval \"$(op signin)\""
	case errors.Is(err, fs.ErrPermission):
		e.Code, e.ExitCode = "PERMISSION_DENIED", ExitAuth
		who := file
		if who == "" {
			who = "that file"
		}
		e.Run = fmt.Sprintf("rerun as a user who can read and write %s (for example with sudo)", who)

	// Not found.
	case errors.Is(err, confedit.ErrMissingKey):
		e.Code, e.ExitCode = "KEY_NOT_FOUND", ExitNotFound
		e.Run = fmt.Sprintf("keymaker describe %s%s   (or add it: keymaker set %s%s)", key, fileArg(file), key, fileArg(file))
	case errors.Is(err, secret.ErrOpNotFound):
		e.Code, e.ExitCode = "OP_NOT_FOUND", ExitNotFound
		e.Run = "check the reference with: op item get ITEM --vault VAULT; create the field first if it is missing"
	case errors.Is(err, fs.ErrNotExist):
		e.Code, e.ExitCode = "FILE_NOT_FOUND", ExitNotFound
		if file == "-" {
			// stdin is the secret channel, so it can never be the file
			// keymaker edits; the touch hint would be nonsense.
			e.Run = `"-" is stdin, not a file: pass --from - for the value and -f <path> for the file to edit`
		} else {
			e.Run = "check the path; keymaker set creates a missing local file"
			if file != "" {
				e.Run += " (or run: touch " + file + ")"
			}
		}

	// Conflict or precondition.
	case errors.Is(err, confedit.ErrKeyExists):
		e.Code, e.ExitCode = "KEY_EXISTS", ExitConflict
		e.Run = fmt.Sprintf("keymaker set %s%s   (without --new, an existing key is updated)", key, fileArg(file))
	case errors.Is(err, confedit.ErrDuplicateKey):
		e.Code, e.ExitCode = "DUPLICATE_KEY", ExitConflict
		e.Run = "remove the extra lines so the key appears once, then rerun"
	case errors.Is(err, confedit.ErrUnparsable):
		e.Code, e.ExitCode = "UNSUPPORTED_LINE", ExitConflict
		e.Run = "rewrite that line as KEY=value (one assignment per line), then rerun"
	case errors.Is(err, confedit.ErrUnencodable):
		e.Code, e.ExitCode = "VALUE_UNENCODABLE", ExitConflict
		e.Run = "choose a value without a newline, or without both ' and $"
	case errors.Is(err, secret.ErrNoClipboard):
		e.Code, e.ExitCode = "NO_CLIPBOARD", ExitConflict
		e.Run = "install wl-clipboard (Wayland) or xclip (X11), or drop --copy"

	// Transient.
	case errors.Is(err, target.ErrUnreachable):
		e.Code, e.Retryable = "HOST_UNREACHABLE", true
		e.Run = fmt.Sprintf("check the host is up and reachable: ssh %s true", hostOf(file))
	}
	return e
}

// hintArgs returns the KEY argument and --file value to quote in hints. The
// file is empty when no concrete path is known, so a hint omits -f rather
// than quoting a placeholder nobody can paste.
func hintArgs(g *globals, c *cobra.Command) (key, file string) {
	key = "KEY"
	if c == nil {
		return key, ""
	}
	if f := c.Flags().Lookup("file"); f != nil && f.Value.String() != "" {
		file = shellWord(f.Value.String())
	} else if g != nil && g.resolvedFile != "" {
		file = shellWord(g.resolvedFile)
	}
	if args := c.Flags().Args(); len(args) > 0 && confedit.ValidateKey(args[0]) == nil {
		key = args[0]
	}
	return key, file
}

// fileArg renders the -f argument of a hint, and nothing when the file is
// unknown.
func fileArg(file string) string {
	if file == "" {
		return ""
	}
	return " -f " + file
}

func hostOf(file string) string {
	if t, err := target.Parse(file); err == nil && t.Remote() {
		return t.Host()
	}
	return "HOST"
}

// shellWord quotes s for a POSIX shell when it needs it, so a Run hint is
// copy-pasteable.
func shellWord(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\r\n'\"$`\\|&;<>()*?[]#~!{}") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// renamedFlags maps flags from rotkey v0.1 and common habits to their
// keymaker spelling, so a reflexive --dry-run gets a pointer, not a shrug.
var renamedFlags = map[string]string{
	"dry-run":   "--preview",
	"dryrun":    "--preview",
	"stdin":     "--from -",
	"generate":  "--from random[:hex|base64[:BYTES]]",
	"from-op":   "--from op://vault/item/field",
	"clip":      "--copy",
	"save-op":   "--save op://vault/item/field",
	"add":       "--new, on keymaker set",
	"force":     "nothing: keymaker never needs force; see --preview",
	"overwrite": "keymaker set, which updates an existing key",
}

// legacyFlag scans argv for a flag keymaker renamed. It runs after a failed
// parse, because a legacy flag before the subcommand makes Cobra misread the
// token after it as an unknown command, so flagError never sees the flag.
func legacyFlag(args []string) (name, hint string, ok bool) {
	for _, a := range args {
		if a == "--" {
			return "", "", false
		}
		rest, isFlag := strings.CutPrefix(a, "--")
		if !isFlag || rest == "" {
			continue
		}
		name, _, _ = strings.Cut(rest, "=")
		if hint, ok := renamedFlags[name]; ok {
			return name, hint, true
		}
	}
	return "", "", false
}

// flagError rewrites pflag's parse errors as usage errors with a suggestion.
func flagError(c *cobra.Command, err error) error {
	msg := err.Error()
	if name, ok := strings.CutPrefix(msg, "unknown flag: --"); ok {
		if hint, ok := renamedFlags[name]; ok {
			msg += "; use " + hint
		} else if s := closestFlag(c, name); s != "" {
			msg += fmt.Sprintf("; did you mean --%s?", s)
		}
	}
	return usageError(c, errors.New(msg))
}

func closestFlag(c *cobra.Command, name string) string {
	best, bestD := "", 3
	visit := func(f *pflag.Flag) {
		if f.Hidden {
			return
		}
		if d := levenshtein(name, f.Name); d < bestD {
			best, bestD = f.Name, d
		}
	}
	c.Flags().VisitAll(visit)
	c.InheritedFlags().VisitAll(visit)
	return best
}

func levenshtein(a, b string) int {
	if len(b) > len(a) {
		a, b = b, a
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
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if ai == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

// legacyCommand turns the two-level commands keymaker shipped before the
// flattened tree into one pointer at the replacement. Scripts and habits
// still type them, and "unknown command" alone would not say what to do.
func legacyCommand(args []string) *Error {
	var words []string
	for _, a := range args {
		if a == "--" {
			break
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		words = append(words, a)
		if len(words) == 2 {
			break
		}
	}
	if len(words) == 0 {
		return nil
	}
	hint := func(run string) *Error {
		return &Error{
			Code:     "USAGE",
			ExitCode: ExitUsage,
			Message:  fmt.Sprintf("%s was replaced", strings.Join(words, " ")),
			Run:      "use: " + run,
		}
	}
	switch words[0] {
	case "keys":
		switch {
		case len(words) > 1 && (words[1] == "create" || words[1] == "update" || words[1] == "add"):
			return hint("keymaker set KEY [--new | --existing]")
		case len(words) > 1 && (words[1] == "describe" || words[1] == "check"):
			return hint("keymaker describe KEY")
		case len(words) > 1 && words[1] == "list":
			return hint("keymaker list")
		default:
			return hint("keymaker set KEY, keymaker describe KEY, keymaker list")
		}
	case "backups":
		if len(words) > 1 && words[1] == "list" {
			return hint("keymaker backups")
		}
	}
	return nil
}
