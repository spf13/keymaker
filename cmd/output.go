package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"golang.org/x/term"
)

// isTerminal reports whether one stream is an interactive terminal. Each of
// stdin, stdout and stderr is checked on its own: `keymaker keys list | jq`
// has a piped stdout but may still prompt on a terminal stdin and stderr.
// A stream may also answer for itself (tests use this to stand in a TTY).
func isTerminal(s any) bool {
	switch v := s.(type) {
	case interface{ IsTerminal() bool }:
		return v.IsTerminal()
	case *os.File:
		return v != nil && term.IsTerminal(int(v.Fd()))
	}
	return false
}

// palette colors one stream. The zero value prints plain text.
type palette struct{ on bool }

// newPalette enables ANSI color only for a terminal, and never when
// NO_COLOR is set, TERM is dumb, or --no-color was passed. Color only ever
// decorates a symbol or word that already carries the meaning.
func newPalette(stream any, noColor bool) palette {
	if noColor || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return palette{}
	}
	return palette{on: isTerminal(stream)}
}

func (p palette) wrap(code, s string) string {
	if !p.on {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (p palette) green(s string) string  { return p.wrap("32", s) }
func (p palette) yellow(s string) string { return p.wrap("33", s) }
func (p palette) red(s string) string    { return p.wrap("1;31", s) }
func (p palette) dim(s string) string    { return p.wrap("2", s) }

// writeJSON writes one JSON document to w.
func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// writeError reports err on stderr: a JSON envelope under --json, otherwise
// "Error: ..." plus the next step.
func writeError(w io.Writer, e *Error, asJSON bool, p palette) {
	if asJSON {
		_ = json.NewEncoder(w).Encode(struct {
			Error *Error `json:"error"`
		}{e})
		return
	}
	_, _ = fmt.Fprintf(w, "%s %s\n", p.red("Error:"), e.Message)
	if e.Run != "" {
		_, _ = fmt.Fprintf(w, "%s %s\n", p.dim("Run:"), e.Run)
	}
}

func octal(m os.FileMode) string { return fmt.Sprintf("%04o", m.Perm()) }
