package secret

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func FuzzParseSourceAndGenerate(f *testing.F) {
	for _, s := range []string{
		"", "prompt", "-",
		"op://Prod/api/key",
		"op://Prod/api/section/key",
		"op:////",
		"op:///a/b",
		"op://a//b",
		"op://a/b/",
		"op://a/b/c/d/e",
		"op://a/b\x00/c",
		"op://a/b\n/c",
		"random", "random:", "random:hex", "random:base64",
		"random:hex:32", "random:base64:48", "random:hex:+32",
		"random:hex:0", "random:hex:-1", "random:hex:1025", "random:rot13",
	} {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, spec string) {
		src, err := ParseSource(spec)
		if err != nil {
			return
		}
		switch src.Kind {
		case FromOnePassword:
			if !strings.HasPrefix(src.Ref, opScheme) {
				t.Fatalf("op ref missing scheme: %q", src.Ref)
			}
			if strings.ContainsAny(src.Ref, "\x00\r\n") {
				t.Fatalf("op ref contains control char: %q", src.Ref)
			}
			v, it, sec, fld, err := parseOpRef(src.Ref)
			if err != nil || v == "" || it == "" || fld == "" {
				t.Fatalf("accepted malformed op ref %q -> (%q,%q,%q,%q,%v)", src.Ref, v, it, sec, fld, err)
			}
		case FromRandom:
			val, err := Generate(src.Gen)
			if err != nil {
				t.Fatalf("Generate(%q) failed after ParseSource(%q): %v", src.Gen, spec, err)
			}
			if val.Empty() {
				t.Fatalf("Generate(%q) returned empty value", src.Gen)
			}
			val.Zero()
			if !val.Empty() {
				t.Fatal("Zero did not clear Value")
			}
		}
	})
}

func FuzzValueRedactionAndScrub(f *testing.F) {
	f.Add("S3NT1NEL-secret-value", "prefix ", " suffix")
	f.Add(`a"b\c<d>&e`, "error: ", " failed")
	f.Add("line1\nline2", "", "")
	f.Add("", "no secret", "")

	f.Fuzz(func(t *testing.T, plain, prefix, suffix string) {
		v := New(plain)
		if !v.Equal(New(plain)) {
			t.Fatal("Value.Equal(self) was false")
		}

		// Every formatting/marshaling surface must return [redacted].
		if got := v.String(); got != redacted {
			t.Fatalf("String() = %q, want %q", got, redacted)
		}
		if got := v.GoString(); got != redacted {
			t.Fatalf("GoString() = %q, want %q", got, redacted)
		}
		if got := fmt.Sprintf("%v|%s|%q|%x|%+v|%#v", v, v, v, v, v, v); got != "[redacted]|[redacted]|[redacted]|[redacted]|[redacted]|[redacted]" {
			t.Fatalf("Format verbs = %q", got)
		}
		if jb, err := json.Marshal(v); err != nil || string(jb) != `"`+redacted+`"` {
			t.Fatalf("MarshalJSON = %q, %v", jb, err)
		}
		if tb, err := v.MarshalText(); err != nil || string(tb) != redacted {
			t.Fatalf("MarshalText = %q, %v", tb, err)
		}
		if lv := v.LogValue(); lv.Kind() != slog.KindString || lv.String() != redacted {
			t.Fatalf("LogValue = %v", lv)
		}

		// Scrubbing must never panic and must remove occurrences of a
		// realistic non-trivial secret.
		marker := "MKR-" + plain + "-END"
		mv := New(marker)
		raw := []byte(prefix + marker + suffix)
		scrubbed := Scrub(raw, mv)
		if !strings.Contains(redacted, marker) && strings.Contains(scrubbed, marker) {
			t.Fatalf("Scrub left marker in output: %q", scrubbed)
		}
		// diagJSON must scrub both raw and JSON-escaped forms of the secret.
		if enc, err := json.Marshal(marker); err == nil && len(enc) > 2 {
			inner := enc[1 : len(enc)-1]
			d := diagJSON(append([]byte("op failed: "), inner...), mv)
			if strings.Contains(d, string(inner)) || strings.Contains(d, marker) {
				t.Fatalf("diagJSON leaked JSON-escaped secret: %q", d)
			}
		}

		v.Zero()
		mv.Zero()
		if v.Len() != 0 || !v.Empty() {
			t.Fatal("Zero failed")
		}
	})
}

func FuzzFromStdin(f *testing.F) {
	f.Add([]byte("secret-value\n"))
	f.Add([]byte("secret-value\r\n"))
	f.Add([]byte(""))
	f.Add([]byte("\n"))
	f.Add([]byte("\r\n"))
	f.Add([]byte("a\x00b\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		v, err := FromStdin(context.Background(), bytes.NewReader(data))
		if err != nil {
			if len(data) >= 8 && strings.Contains(err.Error(), string(data)) {
				t.Fatalf("FromStdin error leaked stdin bytes: %q", err)
			}
			return
		}
		if v.Empty() {
			t.Fatal("FromStdin returned empty Value without error")
		}
		v.Zero()
	})
}
