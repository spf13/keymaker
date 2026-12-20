package cmd

import (
	"strings"
	"testing"
)

func FuzzShellWordAndHelpers(f *testing.F) {
	for _, s := range []string{
		"", "plain.env", "/etc/app.env", "my app's.env", "a\nb", "a;rm -rf /",
		"--json", "--dry-run=true", "-h", "--help", "--",
	} {
		f.Add(s, "--json")
	}

	f.Fuzz(func(t *testing.T, s, b string) {
		q := shellWord(s)
		if q == "" {
			t.Fatalf("shellWord(%q) returned empty string", s)
		}
		if strings.ContainsAny(s, " \t\r\n'\"$`\\|&;<>()*?[]#~!{}") {
			if len(q) < 2 || q[0] != '\'' || q[len(q)-1] != '\'' {
				t.Fatalf("shellWord(%q) = %q, expected single-quoted", s, q)
			}
		}
		args := []string{s, b}
		_ = hasFlag(args, "--json")
		_ = wantsTerseHelp(args)
		_, _, _ = legacyFlag(args)
		if len(s) <= 64 && len(b) <= 64 {
			d := editDistance(s, b, 0, false)
			if d < 0 {
				t.Fatalf("negative distance %d", d)
			}
			if s == b && d != 0 {
				t.Fatalf("editDistance(%q, %q) = %d, want 0", s, b, d)
			}
		}
		_ = parseExamples(s)
	})
}
