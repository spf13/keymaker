package secret

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync/atomic"

	"golang.org/x/term"
)

// maxSecretBytes bounds secret reads from stdin or subprocesses so a runaway
// stream cannot exhaust memory.
const maxSecretBytes = 1 << 20 // 1 MiB

var (
	// ErrNoTerminal means a hidden prompt was needed but there is no
	// terminal to show it on.
	ErrNoTerminal = errors.New("hidden prompt needs a terminal")
	// ErrEmpty means the source produced an empty value; keymaker refuses
	// to blank a key.
	ErrEmpty = errors.New("empty value")
	// ErrBadSpec means a value-source or 1Password reference is malformed.
	ErrBadSpec = errors.New("bad value spec")
)

// Prompt reads the secret from a hidden terminal prompt written to out. It
// refuses to run without a TTY so it can never fall back to echoing input.
// When ctx is canceled (Ctrl+C) it restores the terminal before returning,
// so echo is never left off.
func Prompt(ctx context.Context, key string, in *os.File, out io.Writer) (Value, error) {
	if in == nil || !term.IsTerminal(int(in.Fd())) {
		return Value{}, ErrNoTerminal
	}
	if err := ctx.Err(); err != nil {
		return Value{}, context.Cause(ctx)
	}
	fd := int(in.Fd())
	state, err := term.GetState(fd)
	if err != nil {
		return Value{}, fmt.Errorf("reading terminal state: %w", err)
	}
	_, _ = fmt.Fprintf(out, "Value for %s (input hidden): ", key)
	type result struct {
		b   []byte
		err error
	}
	var canceled atomic.Bool
	done := make(chan result, 1)
	go func() {
		b, err := term.ReadPassword(fd)
		if canceled.Load() {
			clear(b)
			return
		}
		done <- result{b, err}
	}()
	var r result
	select {
	case r = <-done:
	case <-ctx.Done():
		canceled.Store(true)
		_ = term.Restore(fd, state)
		_, _ = fmt.Fprintln(out)
		select {
		case late := <-done:
			clear(late.b)
		default:
		}
		return Value{}, context.Cause(ctx)
	}
	_, _ = fmt.Fprintln(out)
	if r.err != nil {
		clear(r.b)
		return Value{}, fmt.Errorf("reading hidden input: %w", r.err)
	}
	if len(r.b) == 0 {
		return Value{}, fmt.Errorf("%w; refusing to blank the key", ErrEmpty)
	}
	if len(r.b) > maxSecretBytes {
		clear(r.b)
		return Value{}, fmt.Errorf("value exceeds maximum size (%d bytes)", maxSecretBytes)
	}
	return Value{b: r.b}, nil
}

// FromStdin reads the secret from r, stripping one trailing line ending. It
// stops waiting when ctx is canceled or its deadline passes, so --timeout
// bounds a pipe that has not delivered the value yet; the read may still be
// blocked in its goroutine, which dies with the process.
func FromStdin(ctx context.Context, r io.Reader) (Value, error) {
	if err := ctx.Err(); err != nil {
		return Value{}, context.Cause(ctx)
	}
	type result struct {
		b   []byte
		err error
	}
	var canceled atomic.Bool
	done := make(chan result, 1)
	go func() {
		b, err := io.ReadAll(io.LimitReader(r, maxSecretBytes+1))
		if canceled.Load() {
			clear(b)
			return
		}
		done <- result{b: b, err: err}
	}()
	var res result
	select {
	case res = <-done:
	case <-ctx.Done():
		canceled.Store(true)
		select {
		case late := <-done:
			clear(late.b)
		default:
		}
		return Value{}, context.Cause(ctx)
	}
	if res.err != nil {
		clear(res.b)
		return Value{}, fmt.Errorf("reading stdin: %w", res.err)
	}
	b := res.b
	if len(b) > maxSecretBytes {
		clear(b)
		return Value{}, fmt.Errorf("stdin value exceeds maximum size (%d bytes)", maxSecretBytes)
	}
	b = bytes.TrimSuffix(b, []byte("\n"))
	b = bytes.TrimSuffix(b, []byte("\r"))
	if len(b) == 0 {
		return Value{}, fmt.Errorf("%w on stdin", ErrEmpty)
	}
	return Value{b: b}, nil
}

// Generate returns a cryptographically random value from spec, which is
// "hex:N", "base64:N" (N random bytes), or bare "hex"/"base64" (32 bytes).
func Generate(spec string) (Value, error) {
	alg, n, err := parseGenerate(spec)
	if err != nil {
		return Value{}, err
	}
	b := make([]byte, n)
	defer clear(b)
	if _, err := rand.Read(b); err != nil {
		return Value{}, fmt.Errorf("generating random bytes: %w", err)
	}
	switch alg {
	case "hex":
		dst := make([]byte, hex.EncodedLen(n))
		hex.Encode(dst, b)
		return Value{b: dst}, nil
	default: // base64
		dst := make([]byte, base64.StdEncoding.EncodedLen(n))
		base64.StdEncoding.Encode(dst, b)
		return Value{b: dst}, nil
	}
}

func parseGenerate(spec string) (alg string, n int, err error) {
	if spec == "" {
		return "", 0, fmt.Errorf("%w: empty encoding; use hex or base64", ErrBadSpec)
	}
	alg, size, hasSize := strings.Cut(spec, ":")
	switch alg {
	case "hex", "base64":
	default:
		return "", 0, fmt.Errorf("%w: unknown encoding %q; use hex or base64", ErrBadSpec, alg)
	}
	if !hasSize || size == "" {
		return alg, 32, nil
	}
	if size[0] < '0' || size[0] > '9' {
		return "", 0, fmt.Errorf("%w: bad byte count %q", ErrBadSpec, size)
	}
	n, err = strconv.Atoi(size)
	if err != nil || n <= 0 {
		return "", 0, fmt.Errorf("%w: bad byte count %q", ErrBadSpec, size)
	}
	if n > 1024 {
		return "", 0, fmt.Errorf("%w: byte count over 1024", ErrBadSpec)
	}
	return alg, n, nil
}
