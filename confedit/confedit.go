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
	// outer reports a systemd Environment="KEY=value" or Environment='KEY=value'
	// line, where the value sits inside the wrapper's quotes.
	outer      bool
	outerQuote byte
	// value is the raw text between quotes (or the trimmed unquoted text).
	value string
	// tail is everything after the value's closing quote.
	tail string
}

var (
	doubleEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	keyStartTable = func() (t [256]bool) {
		for c := 'a'; c <= 'z'; c++ {
			t[c] = true
		}
		for c := 'A'; c <= 'Z'; c++ {
			t[c] = true
		}
		t['_'] = true
		return t
	}()
	keyCharTable = func() (t [256]bool) {
		t = keyStartTable
		for c := '0'; c <= '9'; c++ {
			t[c] = true
		}
		return t
	}()
	needsQuoteTable = func() (t [256]bool) {
		for _, c := range []byte(" \t'\"\\$#=`;|&<>()*?[]{}~!") {
			t[c] = true
		}
		return t
	}()
)

// ValidateKey reports whether key is a valid dotenv/systemd key.
func ValidateKey(key string) error {
	if key == "" {
		return fmt.Errorf("%w: empty", ErrInvalidKey)
	}
	if !validKey(key) {
		return fmt.Errorf("%w %q: use letters, digits and underscores, not starting with a digit", ErrInvalidKey, key)
	}
	return nil
}

func validKey(key string) bool {
	if key == "" || !keyStartTable[key[0]] {
		return false
	}
	for i := 1; i < len(key); i++ {
		if !keyCharTable[key[i]] {
			return false
		}
	}
	return true
}

// Parse splits data into lines, recording CRLF endings without altering
// anything else. Files containing NUL bytes are refused as corrupt/binary.
func Parse(data []byte) (*Document, error) {
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, fmt.Errorf("%w: file contains NUL byte", ErrUnparsable)
	}
	d := &Document{}
	if len(data) == 0 {
		return d, nil
	}
	text := string(data)
	finalNewline := strings.HasSuffix(text, "\n")
	if finalNewline {
		text = text[:len(text)-1]
	}
	d.lines = make([]line, 0, strings.Count(text, "\n")+1)
	for {
		nl := strings.IndexByte(text, '\n')
		var raw string
		if nl < 0 {
			raw = text
		} else {
			raw = text[:nl]
		}
		l := line{text: raw}
		if len(raw) > 0 && raw[len(raw)-1] == '\r' {
			l.crlf = true
			l.text = raw[:len(raw)-1]
		}
		d.lines = append(d.lines, l)
		if nl < 0 {
			break
		}
		text = text[nl+1:]
	}
	d.finalNewline = finalNewline
	return d, nil
}

// Bytes renders the document back to its original byte shape.
func (d *Document) Bytes() []byte {
	if len(d.lines) == 0 {
		return nil
	}
	total := 0
	for i, l := range d.lines {
		total += len(l.text)
		if l.crlf {
			total++
		}
		if i < len(d.lines)-1 || d.finalNewline {
			total++
		}
	}
	out := make([]byte, 0, total)
	for i, l := range d.lines {
		out = append(out, l.text...)
		if l.crlf {
			out = append(out, '\r')
		}
		if i < len(d.lines)-1 || d.finalNewline {
			out = append(out, '\n')
		}
	}
	return out
}

// parseLine recognizes dotenv, export and systemd assignments. ok is false
// for lines that hold no assignment; err is non-nil for lines that look like
// one but cannot be parsed, which is treated as fatal: keymaker refuses to
// rewrite a file whose lines it does not fully understand.
func parseLine(text string) (a assign, ok bool, err error) {
	if text == "" || !keyStartTable[text[0]] {
		return a, false, nil
	}
	switch {
	case text[0] == 'E' && strings.HasPrefix(text, "Environment="):
		const envPrefix = "Environment="
		rest := text[len(envPrefix):]
		if len(rest) > 0 && (rest[0] == '"' || rest[0] == '\'') {
			q := rest[0]
			// A quoted Environment= wrapper holds exactly one assignment:
			// scan for the FIRST closing quote, honoring backslash escapes
			// for double quotes. Anything but whitespace after it means
			// several assignments (Environment="A=1" "B=2"), which keymaker
			// refuses rather than silently rewriting only the first one.
			end := closingQuote(rest, q)
			if end <= 0 {
				return a, false, fmt.Errorf("%w: unterminated quoted Environment= line", ErrUnparsable)
			}
			if rest[end+1:] != "" && strings.TrimSpace(rest[end+1:]) != "" {
				return a, false, fmt.Errorf("%w: quoted Environment= line with more than one assignment", ErrUnparsable)
			}
			inner := rest[1:end]
			if strings.IndexByte(inner, '\r') >= 0 {
				return a, false, fmt.Errorf("%w: unexpected carriage return in Environment= line", ErrUnparsable)
			}
			eq := strings.IndexByte(inner, '=')
			if eq <= 0 || !validKey(inner[:eq]) {
				return a, false, nil
			}
			return assign{
				key:        inner[:eq],
				format:     Systemd,
				head:       text[:len(envPrefix)+1+eq+1],
				outer:      true,
				outerQuote: q,
				value:      inner[eq+1:],
				tail:       rest[end:],
			}, true, nil
		}
		if strings.IndexByte(rest, '\r') >= 0 {
			return a, false, fmt.Errorf("%w: unexpected carriage return in Environment= line", ErrUnparsable)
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
		k.head = text[:len(envPrefix)+len(k.head)]
		return k, true, nil
	case text[0] == 'e' && (strings.HasPrefix(text, "export ") || strings.HasPrefix(text, "export\t")):
		rest := trimLeftHT(text[len("export"):])
		prefixLen := len(text) - len(rest)
		k, kok, kerr := splitKV(rest)
		if kerr != nil {
			return a, false, kerr
		}
		if !kok {
			return a, false, nil
		}
		if strings.IndexByte(text, '\r') >= 0 {
			return a, false, fmt.Errorf("%w: unexpected carriage return in assignment", ErrUnparsable)
		}
		k.format = Export
		k.head = text[:prefixLen+len(k.head)]
		return k, true, nil
	default:
		k, kok, kerr := splitKV(text)
		if kerr != nil {
			return a, false, kerr
		}
		if !kok {
			return a, false, nil
		}
		if strings.IndexByte(text, '\r') >= 0 {
			return a, false, fmt.Errorf("%w: unexpected carriage return in assignment", ErrUnparsable)
		}
		k.format = Dotenv
		return k, true, nil
	}
}

// splitKV parses KEY=value out of s. The value may carry one pair of
// surrounding quotes; an inline comment after the value, and trailing
// whitespace, are kept in tail so they survive the rewrite.
func splitKV(s string) (a assign, ok bool, err error) {
	if s == "" || !keyStartTable[s[0]] {
		return a, false, nil
	}
	eq := 1
	for eq < len(s) && keyCharTable[s[eq]] {
		eq++
	}
	if eq >= len(s) || s[eq] != '=' {
		return a, false, nil
	}
	key := s[:eq]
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
		trimmedAfter := trimLeftHT(after)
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
	trimmed := trimRightHT(value)
	a.value = trimmed
	a.tail = rest[len(trimmed):]
	return a, true, nil
}

func trimLeftHT(s string) string {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return s[i:]
}

func trimRightHT(s string) string {
	i := len(s)
	for i > 0 && (s[i-1] == ' ' || s[i-1] == '\t') {
		i--
	}
	return s[:i]
}

// closingQuote finds the first closing quote of the style q, honoring
// backslash escapes inside double quotes (single-quoted regions are
// literal in dotenv and systemd).
func closingQuote(s string, q byte) int {
	if len(s) <= 1 {
		return -1
	}
	if q == '\'' {
		if idx := strings.IndexByte(s[1:], '\''); idx >= 0 {
			return idx + 1
		}
		return -1
	}
	if idx := strings.IndexByte(s[1:], '"'); idx >= 0 {
		if strings.IndexByte(s[1:1+idx], '\\') < 0 {
			return idx + 1
		}
	} else {
		return -1
	}
	for i := 1; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == '"' {
			return i
		}
	}
	return -1
}

// commentStart finds a '#' that starts an inline comment: one preceded by
// whitespace. A '#' at the very start of the value region is part of the
// value, so render and parse agree on files keymaker itself wrote.
func commentStart(s string) int {
	pos := 1
	for pos < len(s) {
		idx := strings.IndexByte(s[pos:], '#')
		if idx < 0 {
			return -1
		}
		i := pos + idx
		if s[i-1] == ' ' || s[i-1] == '\t' {
			return i
		}
		pos = i + 1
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
	matchIdx := -1
	var dups []int
	var match assign
	inferred := Dotenv
	for i, l := range d.lines {
		a, ok, err := parseLine(l.text)
		if err != nil {
			return false, fmt.Errorf("line %d: %w", i+1, err)
		}
		if !ok {
			continue
		}
		if a.format == Systemd {
			inferred = Systemd
		} else if a.format == Export && inferred == Dotenv {
			inferred = Export
		}
		if a.key == key {
			if matchIdx < 0 {
				matchIdx = i
				match = a
			} else {
				if len(dups) == 0 {
					dups = append(dups, matchIdx)
				}
				dups = append(dups, i)
			}
		}
	}
	switch {
	case len(dups) > 0:
		return false, fmt.Errorf("%w: %s appears on lines %s", ErrDuplicateKey, key, lineNumbers(dups))
	case matchIdx < 0:
		if !add {
			return false, fmt.Errorf("%w: %s", ErrMissingKey, key)
		}
		text, err := renderNew(key, v, inferred)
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
	newText, err := match.renderLine(v)
	if err != nil {
		return false, err
	}
	if newText == d.lines[matchIdx].text {
		return false, nil
	}
	d.lines[matchIdx].text = newText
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
	found := Key{Name: key}
	var dups []int
	for i, l := range d.lines {
		a, ok, err := parseLine(l.text)
		if err != nil {
			return Key{Name: key}, fmt.Errorf("line %d: %w", i+1, err)
		}
		if !ok || a.key != key {
			continue
		}
		if found.Line == 0 {
			found = Key{Name: a.key, Line: i + 1, Empty: a.value == ""}
		} else {
			if len(dups) == 0 {
				dups = append(dups, found.Line-1)
			}
			dups = append(dups, i)
			found = Key{Name: a.key, Line: i + 1, Empty: a.value == ""}
		}
	}
	if len(dups) > 0 {
		return found, fmt.Errorf("%w: %s appears on lines %s", ErrDuplicateKey, key, lineNumbers(dups))
	}
	return found, nil
}

// Keys lists every assignment in file order, duplicates included. It never
// returns values.
func (d *Document) Keys() ([]Key, error) {
	keys := make([]Key, 0, min(len(d.lines), 64))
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

func renderNew(key string, v secret.Value, format Format) (string, error) {
	if format == Systemd {
		s, err := prepareSystemdValue(v)
		if err != nil {
			return "", err
		}
		if needsQuote(s) {
			return `Environment="` + key + "=" + escapeDouble(s) + `"`, nil
		}
		return "Environment=" + key + "=" + s, nil
	}
	encoded, err := encodeValue(v, format, false, 0)
	if err != nil {
		return "", err
	}
	if format == Export {
		return "export " + key + "=" + encoded, nil
	}
	return key + "=" + encoded, nil
}

// renderLine renders the entire rewritten line for an existing assignment,
// preserving format, outer wrapper, and quoting style whenever safe.
func (a assign) renderLine(v secret.Value) (string, error) {
	if a.format == Systemd {
		s, err := prepareSystemdValue(v)
		if err != nil {
			return "", err
		}
		if a.outer {
			if a.outerQuote == '\'' {
				if !strings.ContainsRune(s, '\'') {
					return a.head + s + a.tail, nil
				}
				return `Environment="` + a.key + "=" + escapeDouble(s) + `"` + a.tail[1:], nil
			}
			return a.head + escapeDouble(s) + a.tail, nil
		}
		if !needsQuote(s) && a.quote == 0 {
			return a.head + s + a.tail, nil
		}
		// Unquoted Environment=KEY=... cannot hold whitespace or quotes safely
		// without wrapping the full assignment in double quotes.
		return `Environment="` + a.key + "=" + escapeDouble(s) + `"` + a.tail, nil
	}
	rendered, err := encodeValue(v, a.format, false, a.quote)
	if err != nil {
		return "", err
	}
	return a.head + rendered + a.tail, nil
}

func prepareSystemdValue(v secret.Value) (string, error) {
	raw := v.Bytes()
	if err := checkRawValue(raw); err != nil {
		return "", err
	}
	s := string(raw)
	if strings.ContainsRune(s, '%') {
		// systemd expands % specifiers (%h, %n, ...) in unit file values;
		// %% is the literal escape.
		s = strings.ReplaceAll(s, "%", "%%")
	}
	return s, nil
}

func checkRawValue(raw []byte) error {
	for _, b := range raw {
		switch b {
		case '\n', '\r':
			return fmt.Errorf("%w: it contains a newline", ErrUnencodable)
		case 0:
			return fmt.Errorf("%w: it contains a NUL byte", ErrUnencodable)
		}
	}
	return nil
}

func encodeValue(v secret.Value, format Format, outer bool, origQuote byte) (string, error) {
	raw := v.Bytes()
	if err := checkRawValue(raw); err != nil {
		return "", err
	}
	s := string(raw)
	if format == Systemd && strings.ContainsRune(s, '%') {
		s = strings.ReplaceAll(s, "%", "%%")
	}
	if outer {
		return escapeDouble(s), nil
	}
	if origQuote == '\'' && !strings.ContainsRune(s, '\'') {
		return "'" + s + "'", nil
	}
	// dotenv-style double quotes expand $VAR and `cmd` in shell parsers, so
	// they are only used when the value has neither.
	if origQuote == '"' && !strings.ContainsAny(s, "$`") {
		return `"` + escapeDouble(s) + `"`, nil
	}
	switch {
	case !needsQuote(s):
		return s, nil
	case !strings.ContainsRune(s, '\''):
		return "'" + s + "'", nil
	case !strings.ContainsAny(s, "$`"):
		return `"` + escapeDouble(s) + `"`, nil
	case strings.ContainsRune(s, '$'):
		return "", fmt.Errorf("%w: it contains both a single quote and a dollar sign, which no quoting style carries safely", ErrUnencodable)
	default:
		return "", fmt.Errorf("%w: it contains both a single quote and a backtick, which no quoting style carries safely", ErrUnencodable)
	}
}

// needsQuote reports whether s must be quoted to survive dotenv, shell, and
// systemd parsing unchanged.
func needsQuote(s string) bool {
	if s == "" {
		return true
	}
	for i := range len(s) {
		if needsQuoteTable[s[i]] {
			return true
		}
	}
	return false
}

// escapeDouble escapes a value for a double-quoted context: backslash and the
// closing quote.
func escapeDouble(s string) string {
	if !strings.ContainsAny(s, `\"`) {
		return s
	}
	return doubleEscaper.Replace(s)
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
