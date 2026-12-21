package cmd

import (
	"bytes"
	"strings"
	"testing"
)

func TestEditDistance(t *testing.T) {
	cases := []struct {
		name, a, b string
		limit      int
		fold       bool
		want       int
	}{
		{"identical", "DATABASE_URL", "DATABASE_URL", 0, false, 0},
		{"one transposition", "DATABASE_PRIMARY_PASSWORD", "DATABASE_PRIMARY_PASSWROD", 0, false, 2},
		{"case folded match", "API_KEY", "api_key", 0, true, 0},
		{"case folded typo", "API_KEY", "api_kez", 2, true, 1},
		{"limit exceeded", "API_KEY", "API_KEY_EXTRA", 2, true, 3},
		{"limit met", "KEY", "KEE", 2, true, 1},
		// The long side must not size the DP row: 4095 against 2 is 4093
		// deletions plus one substitution, and the shorter string is the
		// one swapped to b either way.
		{"long against short", strings.Repeat("A", 4095), "AB", 0, false, 4094},
		{"short against long", "AB", strings.Repeat("A", 4095), 0, false, 4094},
		{"empty", "", "abc", 0, false, 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := editDistance(tc.a, tc.b, tc.limit, tc.fold); got != tc.want {
				t.Errorf("editDistance(%q...) = %d, want %d", tc.a[:min(len(tc.a), 16)], got, tc.want)
			}
		})
	}
}

// A retired two-level command points at its replacement without doubling the
// prefix: the rendered output reads "Run: keymaker set ...", never
// "Run: use: ...".
func TestLegacyCommandHintHasNoDoubledPrefix(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"keys", "update", "API_KEY"}, "Error: keys update was replaced\nRun: keymaker set KEY [--new | --existing]\n"},
		{[]string{"keys", "list"}, "Error: keys list was replaced\nRun: keymaker list\n"},
		{[]string{"backups", "list"}, "Error: backups list was replaced\nRun: keymaker backups\n"},
	}
	for _, tc := range cases {
		e := legacyCommand(tc.args)
		if e == nil {
			t.Fatalf("legacyCommand(%q) = nil", tc.args)
		}
		var buf bytes.Buffer
		writeError(&buf, e, false, palette{})
		if got := buf.String(); got != tc.want {
			t.Errorf("legacyCommand(%q) rendered %q, want %q", tc.args, got, tc.want)
		}
		if strings.Contains(buf.String(), "Run: use:") {
			t.Errorf("legacyCommand(%q) rendered a doubled prefix: %q", tc.args, buf.String())
		}
	}
}
