// Package secret carries a secret from its source to a config file without
// letting it reach a terminal, a log line, or a child process's argument
// list.
package secret

import (
	"bytes"
	"fmt"
	"io"
	"strings"
)

const redacted = "[redacted]"

// Value holds a secret. String, GoString, Format and MarshalJSON all hide the
// contents, so a Value survives being logged or printed by mistake. Bytes is
// the only accessor that returns plaintext.
type Value struct {
	b []byte
}

// New wraps s as a secret.
func New(s string) Value { return Value{b: []byte(s)} }

// Bytes returns the plaintext. Call it only where the value is consumed: a
// write, a comparison, or a subprocess's stdin.
func (v Value) Bytes() []byte { return v.b }

// Len reports the value length in bytes.
func (v Value) Len() int { return len(v.b) }

// Empty reports whether the value is empty.
func (v Value) Empty() bool { return len(v.b) == 0 }

// Equal reports whether two values hold the same bytes.
func (v Value) Equal(o Value) bool { return bytes.Equal(v.b, o.b) }

// Zero overwrites the plaintext. It cannot help with copies the runtime has
// already made, but it shortens the window in this process.
func (v *Value) Zero() {
	for i := range v.b {
		v.b[i] = 0
	}
	v.b = nil
}

func (v Value) String() string                     { return redacted }
func (v Value) GoString() string                   { return redacted }
func (v Value) Format(s fmt.State, _ rune)         { _, _ = io.WriteString(s, redacted) }
func (v Value) MarshalJSON() ([]byte, error)       { return []byte(`"` + redacted + `"`), nil }
func (v Value) WriteTo(w io.Writer) (int64, error) { n, err := w.Write(v.b); return int64(n), err }

// Scrub replaces every occurrence of v in text with [redacted]. Use it on
// subprocess diagnostics before printing them: a tool that echoes its input
// must not leak it into keymaker's output.
func Scrub(text []byte, v Value) string {
	s := string(text)
	if len(v.b) == 0 {
		return s
	}
	return strings.ReplaceAll(s, string(v.b), redacted)
}
