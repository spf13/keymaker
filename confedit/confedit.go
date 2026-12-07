// Package confedit rewrites a KEY=value line inside a config file while
// preserving every other byte of it: line endings, export prefixes, systemd
// Environment= wrappers, and the original quoting style when it is safe.
package confedit

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/keymaker/secret"
)

// Format is the line shape a key was found in.
type Format int

const (
	// Dotenv is a bare KEY=value line.
	Dotenv Format = iota
	// Export is an `export KEY=value` line.
	Export
	// Systemd is an Environment=KEY=value line.
	Systemd
)

var (
	// ErrMissingKey is returned when an update names a key the file lacks.
	ErrMissingKey = errors.New("key not found")
	// ErrInvalidKey is returned for a key name no format can carry.
	ErrInvalidKey = errors.New("invalid key")
	// ErrKeyExists is returned when a create names a key the file has.
	ErrKeyExists = errors.New("key already exists")
	// ErrUnparsable is returned for a line that looks like an assignment
	// but cannot be fully understood; keymaker refuses to rewrite around it.
	ErrUnparsable = errors.New("unsupported line")
	// ErrUnencodable is returned for a value no quoting style can carry.
	ErrUnencodable = errors.New("value cannot be encoded")
	// ErrDuplicateKey is returned when the key appears more than once.
	ErrDuplicateKey = errors.New("duplicate key")
)

// Document is a parsed config file.
type Document struct {
	lines []line
	// finalNewline records whether the file ends in a newline.
	finalNewline bool
}

type line struct {
	text string
	crlf bool
}

// assign is a parsed KEY=value line.
type assign struct {
	key    string
	format Format
	// head is everything through the '=' that starts the value region,
	// including any systemd Environment= wrapper and its opening quote.
	head string
	// quote is the quote character around the value: 0, '\'' or '"'.
	quote byte
	// outer reports a systemd Environment="KEY=value" line, where the value
	// sits inside the wrapper's double quotes and must be escaped for them.
	outer bool
	// value is the raw text between quotes (or the trimmed unquoted text).
	value string
	// tail is everything after the value's closing quote.
	tail string
}

// ValidateKey reports whether key is a valid dotenv/systemd key.
func ValidateKey(key string) error {
	if key == "" {
		return fmt.Errorf("%w: empty", ErrInvalidKey)
	}
	for i := range len(key) {
		c := key[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '_':
		case c >= '0' && c <= '9' && i > 0:
		default:
			return fmt.Errorf("%w %q: use letters, digits and underscores, not starting with a digit", ErrInvalidKey, key)
		}
	}
	return nil
}

func validKey(key string) bool { return ValidateKey(key) == nil }

// Parse splits data into lines, recording CRLF endings without altering
// anything else.
func Parse(data []byte) (*Document, error) {
	d := &Document{}
	if len(data) == 0 {
		return d, nil
	}
	text := string(data)
	finalNewline := strings.HasSuffix(text, "\n")
	if finalNewline {
		text = text[:len(text)-1]
	}
	for _, raw := range strings.Split(text, "\n") {
		l := line{text: raw}
		if strings.HasSuffix(raw, "\r") {
			l.crlf = true
			l.text = raw[:len(raw)-1]
		}
		d.lines = append(d.lines, l)
	}
	d.finalNewline = finalNewline
	return d, nil
}

// Bytes renders the document back to its original byte shape.
func (d *Document) Bytes() []byte {
	var b bytes.Buffer
	for i, l := range d.lines {
		b.WriteString(l.text)
		if l.crlf {
			b.WriteByte('\r')
		}
		if i < len(d.lines)-1 || d.finalNewline {
			b.WriteByte('\n')
		}
	}
	return b.Bytes()
}

// parseLine recognizes dotenv, export and systemd assignments. ok is false
// for lines that hold no assignment; err is non-nil for lines that look like
// one but cannot be parsed, which is treated as fatal: keymaker refuses to
// rewrite a file whose lines it does not fully understand.
func parseLine(text string) (a assign, ok bool, err error) {
	switch {
	case strings.HasPrefix(text, "Environment="):
		rest := text[len("Environment="):]
		if strings.HasPrefix(rest, `"`) {
			// A quoted Environment= wrapper holds exactly one assignment:
			// scan for the FIRST closing quote, honoring backslash escapes.
			// Anything but whitespace after it means several assignments
			// (Environment="A=1" "B=2"), which keymaker refuses rather than
			// silently rewriting only the first one.
			end := closingQuote(rest, '"')
			if end <= 0 {
				return a, false, fmt.Errorf("%w: unterminated quoted Environment= line", ErrUnparsable)
			}
			if strings.TrimSpace(rest[end+1:]) != "" {
				return a, false, fmt.Errorf("%w: quoted Environment= line with more than one assignment", ErrUnparsable)
			}
			k, kok, kerr := splitKV(rest[1:end])
			if kerr != nil {
				return a, false, kerr
			}
			if !kok {
				return a, false, nil
			}
			k.format = Systemd
			k.outer = true
			k.head = `Environment="` + k.head
			// The whole inner region, including any quotes around the
			// value, is replaced by the rendered value.
			k.quote = 0
			k.tail = `"`
			return k, true, nil
		}
		// An unquoted Environment= line splits on whitespace into several
		// assignments; keymaker only rewrites lines with exactly one.
		if strings.ContainsAny(strings.TrimRight(rest, " \t"), " \t") {
			return a, false, fmt.Errorf("%w: Environment= line with several assignments", ErrUnparsable)
		}
		k, kok, kerr := splitKV(rest)
		if kerr != nil {
			return a, false, kerr
		}
		if !kok {
			return a, false, nil
		}
		k.format = Systemd
		k.head = "Environment=" + k.head
		return k, true, nil
	case strings.HasPrefix(text, "export "):
		k, kok, kerr := splitKV(text[len("export "):])
		if kerr != nil {
			return a, false, kerr
		}
		if !kok {
			return a, false, nil
		}
		k.format = Export
		k.head = "export " + k.head
		return k, true, nil
	default:
		k, kok, kerr := splitKV(text)
		if kerr != nil {
			return a, false, kerr
		}
		if !kok {
			return a, false, nil
		}
		k.format = Dotenv
		return k, true, nil
	}
}

// splitKV parses KEY=value out of s. The value may carry one pair of
// surrounding quotes; an inline comment after the value, and trailing
// whitespace, are kept in tail so they survive the rewrite.
func splitKV(s string) (a assign, ok bool, err error) {
	eq := strings.IndexByte(s, '=')
	if eq <= 0 {
		return a, false, nil
	}
	key := s[:eq]
	if !validKey(key) {
		return a, false, nil
	}
	a.key = key
	a.head = s[:eq+1]
	rest := s[eq+1:]
	if rest == "" {
		return a, true, nil
	}
	if q := rest[0]; q == '"' || q == '\'' {
		end := closingQuote(rest, q)
		if end <= 0 {
			return a, false, fmt.Errorf("%w: cannot parse quoted value of %s", ErrUnparsable, key)
		}
		after := rest[end+1:]
		trimmedAfter := strings.TrimLeft(after, " \t")
		if trimmedAfter != "" && trimmedAfter[0] != '#' {
			return a, false, fmt.Errorf("%w: unexpected text after quoted value of %s", ErrUnparsable, key)
		}
		a.quote = q
		a.value = rest[1:end]
		a.tail = after
		return a, true, nil
	}
	value := rest
	if i := commentStart(rest); i >= 0 {
		value = rest[:i]
	}
	trimmed := strings.TrimRight(value, " \t")
	a.value = trimmed
	a.tail = rest[len(trimmed):]
	return a, true, nil
}

// closingQuote finds the first closing quote of the style q, honoring
// backslash escapes inside double quotes (single-quoted regions are
// literal in dotenv and systemd).
func closingQuote(s string, q byte) int {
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

// commentStart finds a '#' that starts an inline comment: one preceded by
// whitespace. A '#' at the very start of the value region is part of the
// value, so render and parse agree on files keymaker itself wrote.
func commentStart(s string) int {
	for i := 1; i < len(s); i++ {
		if s[i] == '#' && (s[i-1] == ' ' || s[i-1] == '\t') {
			return i
		}
	}
	return -1
}

// Set replaces key's value. Missing keys are an error unless add is set, in
// which case the key is appended in the format the file already uses. It
// reports whether the rendered file changed.
func (d *Document) Set(key string, v secret.Value, add bool) (bool, error) {
	if err := ValidateKey(key); err != nil {
		return false, err
	}
	var at []int
	var match assign
	for i, l := range d.lines {
		a, ok, err := parseLine(l.text)
		if err != nil {
			return false, fmt.Errorf("line %d: %w", i+1, err)
		}
		if ok && a.key == key {
			at = append(at, i)
			match = a
		}
	}
	switch {
	case len(at) > 1:
		return false, fmt.Errorf("%w: %s appears on lines %s", ErrDuplicateKey, key, lineNumbers(at))
	case len(at) == 0:
		if !add {
			return false, fmt.Errorf("%w: %s", ErrMissingKey, key)
		}
		text, err := renderNew(key, v, d.format())
		if err != nil {
			return false, err
		}
		if len(d.lines) == 0 {
			// A file that did not exist as text still gets a proper
			// trailing newline once it has a line.
			d.finalNewline = true
		}
		crlf := false
		if n := len(d.lines); n > 0 {
			crlf = d.lines[n-1].crlf
		}
		d.lines = append(d.lines, line{text: text, crlf: crlf})
		return true, nil
	}
	rendered, err := match.encode(v)
	if err != nil {
		return false, err
	}
	newText := match.head + rendered + match.tail
	if newText == d.lines[at[0]].text {
		return false, nil
	}
	d.lines[at[0]].text = newText
	return true, nil
}

// Lookup reports whether key is present and whether its value is non-empty.
// It never returns the value itself.
func (d *Document) Lookup(key string) (present, nonEmpty bool, err error) {
	k, err := d.Find(key)
	if err != nil {
		return k.Line > 0, false, err
	}
	return k.Line > 0, k.Line > 0 && !k.Empty, nil
}

// Key describes one assignment without its value.
type Key struct {
	Name string
	// Line is the 1-based line number; 0 means the key is absent.
	Line  int
	Empty bool
}

// Find locates key. A missing key returns a zero Line and no error; a key
// that appears twice returns ErrDuplicateKey.
func (d *Document) Find(key string) (Key, error) {
	keys, err := d.Keys()
	if err != nil {
		return Key{Name: key}, err
	}
	var found Key
	var at []int
	for _, k := range keys {
		if k.Name == key {
			at = append(at, k.Line-1)
			found = k
		}
	}
	if len(at) > 1 {
		return found, fmt.Errorf("%w: %s appears on lines %s", ErrDuplicateKey, key, lineNumbers(at))
	}
	if len(at) == 0 {
		return Key{Name: key}, nil
	}
	return found, nil
}

// Keys lists every assignment in file order, duplicates included. It never
// returns values.
func (d *Document) Keys() ([]Key, error) {
	var keys []Key
	for i, l := range d.lines {
		a, ok, err := parseLine(l.text)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		if ok {
			keys = append(keys, Key{Name: a.key, Line: i + 1, Empty: a.value == ""})
		}
	}
	return keys, nil
}

// Lines reports how many lines the document has.
func (d *Document) Lines() int { return len(d.lines) }

// format guesses the line shape for a newly added key: systemd if the file
// has any Environment= lines, then export, then plain dotenv.
func (d *Document) format() Format {
	format := Dotenv
	for _, l := range d.lines {
		a, ok, err := parseLine(l.text)
		if err != nil || !ok {
			continue
		}
		if a.format == Systemd {
			return Systemd
		}
		if a.format == Export {
			format = Export
		}
	}
	return format
}

func renderNew(key string, v secret.Value, format Format) (string, error) {
	encoded, err := encodeValue(v, format, false, 0)
	if err != nil {
		return "", err
	}
	switch format {
	case Systemd:
		return "Environment=" + key + "=" + encoded, nil
	case Export:
		return "export " + key + "=" + encoded, nil
	default:
		return key + "=" + encoded, nil
	}
}

// encode renders the value region that sits between a.head and a.tail,
// keeping the original quote style when the value is representable in it.
func (a assign) encode(v secret.Value) (string, error) {
	return encodeValue(v, a.format, a.outer, a.quote)
}

func encodeValue(v secret.Value, format Format, outer bool, origQuote byte) (string, error) {
	s := string(v.Bytes())
	if strings.ContainsAny(s, "\n\r") {
		return "", fmt.Errorf("%w: it contains a newline", ErrUnencodable)
	}
	if format == Systemd {
		// systemd expands % specifiers (%h, %n, ...) in unit file values;
		// %% is the literal escape.
		s = strings.ReplaceAll(s, "%", "%%")
	}
	if outer {
		// Inside Environment="KEY=value" the value already sits in double
		// quotes; escape for that context and add no quotes of its own.
		return escapeDouble(s), nil
	}
	if origQuote == '\'' && !strings.ContainsRune(s, '\'') {
		return "'" + s + "'", nil
	}
	// dotenv-style double quotes expand $VAR in several parsers, so they are
	// only used when the value has no dollar sign to expand.
	if origQuote == '"' && !strings.ContainsRune(s, '$') {
		return `"` + escapeDouble(s) + `"`, nil
	}
	switch {
	case !needsQuote(s):
		return s, nil
	case !strings.ContainsRune(s, '\''):
		return "'" + s + "'", nil
	case !strings.ContainsRune(s, '$'):
		return `"` + escapeDouble(s) + `"`, nil
	default:
		return "", fmt.Errorf("%w: it contains both a single quote and a dollar sign, which no quoting style carries safely", ErrUnencodable)
	}
}

// needsQuote reports whether s must be quoted to survive dotenv and systemd
// parsing unchanged.
func needsQuote(s string) bool {
	if s == "" {
		return true
	}
	return strings.ContainsAny(s, " \t'\"\\$#=")
}

// escapeDouble escapes a value for a double-quoted context: backslash and the
// closing quote.
func escapeDouble(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return r.Replace(s)
}

func lineNumbers(at []int) string {
	var b strings.Builder
	for i, n := range at {
		if i > 0 {
			b.WriteString(", ")
		}
		_, _ = fmt.Fprintf(&b, "%d", n+1)
	}
	return b.String()
}
