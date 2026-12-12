package target

import (
	"bytes"
	"strings"
	"testing"
)

func FuzzParseTarget(f *testing.F) {
	for _, s := range []string{
		"",
		"/etc/app.env",
		"app.env",
		`C:\secrets\app.env`,
		"C:/secrets/app.env",
		"host.example:/etc/app.env",
		"user@host:/etc/app.env",
		"[::1]:/etc/app.env",
		"user@[2001:db8::1]:/etc/app.env",
		"-oProxyCommand=evil:/etc/app.env",
		"user@-oProxyCommand=evil:/etc/app.env",
		"user@:/etc/app.env",
		"a@@b:/etc/app.env",
		"host:",
		"host:/a\x00b",
		"host:/a\nb",
		"[::1",
		"[]:/etc/a",
	} {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, spec string) {
		tgt, err := Parse(spec)
		if err != nil {
			return
		}
		if tgt.String() != spec {
			t.Fatalf("String() = %q, want %q", tgt.String(), spec)
		}
		if strings.ContainsAny(tgt.Path(), "\x00\r\n") || strings.ContainsAny(tgt.Host(), "\x00\r\n") {
			t.Fatalf("accepted control char in target: host=%q path=%q", tgt.Host(), tgt.Path())
		}
		if tgt.Remote() {
			if tgt.Path() == "" {
				t.Fatalf("remote target %q has empty path", spec)
			}
			if strings.HasPrefix(tgt.Host(), "-") {
				t.Fatalf("remote host starts with '-': %q", tgt.Host())
			}
		}
	})
}

func FuzzParseModeAndScrubDiag(f *testing.F) {
	f.Add([]byte("600\n"), []byte("KEY=S3NT1NEL-val\n"), "S3NT1NEL-val")
	f.Add([]byte("0644"), []byte("KEY=\"S3NT1NEL-val\"\r\n"), "S3NT1NEL-val")
	f.Add([]byte("100600"), []byte("Environment=\"KEY=S3NT1NEL-val\"\n"), "S3NT1NEL-val")
	f.Add([]byte("garbage0644"), []byte("export KEY='S3NT1NEL-val' # c\n"), "S3NT1NEL-val")
	f.Add([]byte("4755"), []byte("Environment=KEY=S3NT1NEL-val\n"), "S3NT1NEL-val")
	f.Add([]byte(""), []byte(""), "")

	f.Fuzz(func(t *testing.T, modeOut, fileData []byte, secretVal string) {
		if m, err := parseMode(modeOut); err == nil {
			if m > 0o777 {
				t.Fatalf("parseMode(%q) = %o, exceeds 0777", modeOut, m)
			}
		}
		_ = scrubRemoteDiag(modeOut, fileData)

		// Verify a secret placed in a KEY=value payload is scrubbed from echoed
		// stderr across LF, CRLF, and bare-value echoes.
		if len(secretVal) >= 4 && !strings.ContainsAny(secretVal, "\n\r\x00'\"\\# \t") && !strings.Contains("[redacted]", secretVal) {
			payload := []byte("KEY=" + secretVal + "\r\nOTHER=1\r\n")
			for _, echoed := range [][]byte{
				payload,
				[]byte("remote err: KEY=" + secretVal),
				[]byte("remote err: " + secretVal + " rejected"),
			} {
				got := scrubRemoteDiag(echoed, payload)
				if strings.Contains(got, secretVal) {
					t.Fatalf("scrubRemoteDiag leaked secret %q in %q (echoed=%q)", secretVal, got, echoed)
				}
			}
		}
		// Ensure shQuote always returns single-quoted POSIX-safe text.
		q := shQuote(string(bytes.TrimSpace(modeOut)))
		if len(q) < 2 || q[0] != '\'' || q[len(q)-1] != '\'' {
			t.Fatalf("shQuote did not wrap in single quotes: %q", q)
		}
	})
}
