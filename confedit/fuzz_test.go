package confedit

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/spf13/keymaker/secret"
)

func FuzzParseAndRoundTrip(f *testing.F) {
	seeds := [][]byte{
		[]byte(""),
		[]byte("\n"),
		[]byte("\r\n"),
		[]byte("KEY=val\n"),
		[]byte("KEY=val"),
		[]byte("KEY=\"quoted \\\"val\\\"\" # comment\n"),
		[]byte("KEY='single' # note\r\nOTHER=1\r\n"),
		[]byte("export KEY=val\n"),
		[]byte("export   \t KEY='val'\n"),
		[]byte("Environment=KEY=val\n"),
		[]byte("Environment=\"KEY=val with spaces\"\n"),
		[]byte("Environment='KEY=val with spaces'\n"),
		[]byte("Environment=\"A=1\" \"B=2\"\n"),
		[]byte("Environment=A=1 B=2\n"),
		[]byte("KEY=\"unterminated\n"),
		[]byte("KEY='unterminated\n"),
		[]byte("KEY=\"a\" trailing\n"),
		[]byte("KEY=a\rKEY=b\n"),
		[]byte("KEY=a\x00b\n"),
		[]byte("# comment\n\n=bad\n1BAD=x\nKEY=#val\n"),
		[]byte("Environment=\"KEY=\\\"escaped\\\\\\\"\"\n"),
		[]byte("Environment=\"KEY='unterminated\"\n"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		doc, err := Parse(data)
		if bytes.IndexByte(data, 0) >= 0 {
			if !errors.Is(err, ErrUnparsable) {
				t.Fatalf("Parse with NUL byte: err = %v, want ErrUnparsable", err)
			}
			return
		}
		if err != nil {
			t.Fatalf("Parse(%q) unexpected error: %v", data, err)
		}
		got := doc.Bytes()
		if !bytes.Equal(got, data) {
			t.Fatalf("round-trip mismatch:\n in: %q\nout: %q", data, got)
		}
		_, _ = doc.Keys()
		_, _ = doc.Find("KEY")
		_, _, _ = doc.Lookup("KEY")
	})
}

func FuzzSetAndReparse(f *testing.F) {
	f.Add([]byte("KEY=old\n"), "KEY", "new-secret-value", false)
	f.Add([]byte("KEY=\"old\" # note\n"), "KEY", "val with spaces & $vars", false)
	f.Add([]byte("KEY='old'\n"), "KEY", "it's a value", false)
	f.Add([]byte("export KEY=old\n"), "KEY", "semi;pipe|back`tick`", false)
	f.Add([]byte("Environment=KEY=old\n"), "KEY", "a b %h \"q\" 's'", false)
	f.Add([]byte("Environment=\"KEY=old\"  \n"), "KEY", "'unterminated # not comment", false)
	f.Add([]byte("Environment='KEY=old'\n"), "KEY", "has ' and %n", false)
	f.Add([]byte("OTHER=1\r\n"), "KEY", "created-secret", true)
	f.Add([]byte("Environment=OTHER=1\n"), "KEY", "has spaces & 50%", true)
	f.Add([]byte("KEY=old\n"), "KEY", "bad'and$both", false)
	f.Add([]byte("KEY=old\n"), "KEY", "bad\nnewline", false)
	f.Add([]byte("KEY=old\n"), "KEY", "bad\x00nul", false)

	f.Fuzz(func(t *testing.T, data []byte, key, val string, add bool) {
		// Use a distinct marker inside val when checking error non-echoing so
		// incidental collisions with static words like "key" don't false-positive.
		doc, err := Parse(data)
		if err != nil {
			assertNoSecretLeak(t, "Parse", err, key, val)
			return
		}
		v := secret.New(val)
		_, err = doc.Set(key, v, add)
		if err != nil {
			assertNoSecretLeak(t, "Set", err, key, val)
			return
		}
		out := doc.Bytes()
		doc2, err := Parse(out)
		if err != nil {
			t.Fatalf("output failed to re-parse: %v\ninput=%q key=%q val=%q out=%q", err, data, key, val, out)
		}
		found, err := doc2.Find(key)
		if err != nil || found.Line == 0 {
			t.Fatalf("key %q not found after Set: found=%+v err=%v\nout=%q", key, found, err, out)
		}
		// Idempotence: setting the exact same value a second time must succeed
		// and report changed == false.
		changed2, err := doc2.Set(key, v, false)
		if err != nil {
			t.Fatalf("second Set failed: %v\nout=%q", err, out)
		}
		if changed2 {
			t.Fatalf("second Set was not idempotent:\nfirst:  %q\nsecond: %q\nval:    %q", out, doc2.Bytes(), val)
		}
	})
}

func assertNoSecretLeak(t *testing.T, op string, err error, key, val string) {
	t.Helper()
	if len(val) < 8 || strings.Contains(key, val) {
		return
	}
	msg := err.Error()
	// Ignore cases where the fuzzed value happens to be a substring of static error prose.
	if strings.Contains(msg, val) && !isStaticErrorWord(val) {
		t.Fatalf("%s error leaked secret value: err=%q", op, msg)
	}
}

func isStaticErrorWord(s string) bool {
	const staticProse = "invalid key empty use letters digits and underscores not starting with a digit " +
		"unsupported line file contains NUL byte unterminated quoted Environment= line with more than one assignment " +
		"several assignments unexpected carriage return in assignment cannot parse quoted value of unexpected text after quoted value of " +
		"duplicate key appears on lines key not found value cannot be encoded it contains a newline NUL byte " +
		"both a single quote and a dollar sign backtick which no quoting style carries safely"
	return strings.Contains(staticProse, s)
}

func FuzzValidateKey(f *testing.F) {
	for _, s := range []string{"", "A", "_KEY_1", "1BAD", "A-B", "A=B", "A\x00B", "KEY\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, key string) {
		err := ValidateKey(key)
		valid := len(key) > 0
		for i := range len(key) {
			c := key[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || (i > 0 && c >= '0' && c <= '9')
			if !ok {
				valid = false
				break
			}
		}
		if valid && err != nil {
			t.Fatalf("ValidateKey(%q) = %v, want nil", key, err)
		}
		if !valid && !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("ValidateKey(%q) = %v, want ErrInvalidKey", key, err)
		}
	})
}
