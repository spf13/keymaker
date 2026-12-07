package secret

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/term"
)

// Prompt reads the secret from a hidden terminal prompt. It refuses to run
// without a TTY so it can never fall back to echoing input.
func Prompt(key string, in *os.File, out io.Writer) (Value, error) {
	if in == nil || !term.IsTerminal(int(in.Fd())) {
		return Value{}, errors.New("hidden prompt needs a terminal; use --stdin, --generate, or --from-op")
	}
	fmt.Fprintf(out, "Value for %s (input hidden): ", key)
	b, err := term.ReadPassword(int(in.Fd()))
	fmt.Fprintln(out)
	if err != nil {
		return Value{}, fmt.Errorf("reading hidden input: %w", err)
	}
	if len(b) == 0 {
		return Value{}, errors.New("empty value; refusing to blank the key")
	}
	return Value{b: b}, nil
}

// FromStdin reads the secret from r, stripping one trailing line ending.
func FromStdin(r io.Reader) (Value, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return Value{}, fmt.Errorf("reading stdin: %w", err)
	}
	b = bytes.TrimSuffix(b, []byte("\n"))
	b = bytes.TrimSuffix(b, []byte("\r"))
	if len(b) == 0 {
		return Value{}, errors.New("empty value on stdin")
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
	if _, err := rand.Read(b); err != nil {
		return Value{}, fmt.Errorf("generating random bytes: %w", err)
	}
	switch alg {
	case "hex":
		return New(hex.EncodeToString(b)), nil
	default: // base64
		return New(base64.StdEncoding.EncodeToString(b)), nil
	}
}

func parseGenerate(spec string) (alg string, n int, err error) {
	if spec == "" {
		return "", 0, errors.New("empty --generate spec; use hex:32 or base64:32")
	}
	alg, size, hasSize := strings.Cut(spec, ":")
	switch alg {
	case "hex", "base64":
	default:
		return "", 0, fmt.Errorf("--generate: unknown encoding %q; use hex:N or base64:N", alg)
	}
	if !hasSize || size == "" {
		return alg, 32, nil
	}
	n, err = strconv.Atoi(size)
	if err != nil || n <= 0 {
		return "", 0, fmt.Errorf("--generate: bad byte count %q", size)
	}
	if n > 1024 {
		return "", 0, errors.New("--generate: byte count over 1024")
	}
	return alg, n, nil
}
