package confedit

import (
	"fmt"
	"strings"
	"testing"

	"github.com/spf13/keymaker/secret"
)

func TestSet(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		key     string
		value   string
		add     bool
		want    string
		changed bool
		wantErr string
	}{
		{name: "dotenv unquoted", in: "KEY=old\nOTHER=1\n", key: "KEY", value: "new",
			want: "KEY=new\nOTHER=1\n", changed: true},
		{name: "unquoted trailing spaces kept", in: "KEY=old  \n", key: "KEY", value: "new",
			want: "KEY=new  \n", changed: true},
		{name: "double quotes kept", in: "KEY=\"old\"\n", key: "KEY", value: "new",
			want: "KEY=\"new\"\n", changed: true},
		{name: "single quotes kept", in: "KEY='old'\n", key: "KEY", value: "new",
			want: "KEY='new'\n", changed: true},
		{name: "spaces in value get single quotes", in: "KEY=old\n", key: "KEY", value: "a b",
			want: "KEY='a b'\n", changed: true},
		{name: "dollar in value", in: "KEY=old\n", key: "KEY", value: "a$b",
			want: "KEY='a$b'\n", changed: true},
		{name: "hash in value", in: "KEY=old\n", key: "KEY", value: "a#b",
			want: "KEY='a#b'\n", changed: true},
		{name: "double quote char in value", in: "KEY=old\n", key: "KEY", value: "a\"b",
			want: "KEY='a\"b'\n", changed: true},
		{name: "single quote char in value", in: "KEY=old\n", key: "KEY", value: "a'b",
			want: "KEY=\"a'b\"\n", changed: true},
		{name: "backslash in value", in: "KEY=old\n", key: "KEY", value: "a\\b",
			want: "KEY='a\\b'\n", changed: true},
		{name: "equals in value", in: "KEY=old\n", key: "KEY", value: "a=b",
			want: "KEY='a=b'\n", changed: true},
		{name: "several specials at once", in: "KEY=old\n", key: "KEY", value: "a$b\"c#d=e f",
			want: "KEY='a$b\"c#d=e f'\n", changed: true},
		{name: "tab in value", in: "KEY=old\n", key: "KEY", value: "a\tb",
			want: "KEY='a\tb'\n", changed: true},
		{name: "single quote plus dollar is refused", in: "KEY=old\n", key: "KEY", value: "a'$b",
			wantErr: "dollar sign"},
		{name: "newline in value is refused", in: "KEY=old\n", key: "KEY", value: "a\nb",
			wantErr: "newline"},
		{name: "export", in: "export KEY=old\n", key: "KEY", value: "new",
			want: "export KEY=new\n", changed: true},
		{name: "export quoted", in: "export KEY=\"old\"\n", key: "KEY", value: "new",
			want: "export KEY=\"new\"\n", changed: true},
		{name: "systemd unquoted", in: "Environment=KEY=old\n", key: "KEY", value: "new",
			want: "Environment=KEY=new\n", changed: true},
		{name: "systemd quoted", in: "Environment=\"KEY=old\"\n", key: "KEY", value: "new",
			want: "Environment=\"KEY=new\"\n", changed: true},
		{name: "systemd quoted spaces stay inside", in: "Environment=\"KEY=old\"\n", key: "KEY", value: "a b",
			want: "Environment=\"KEY=a b\"\n", changed: true},
		{name: "systemd quoted double quote escaped", in: "Environment=\"KEY=old\"\n", key: "KEY", value: "a\"b",
			want: "Environment=\"KEY=a\\\"b\"\n", changed: true},
		{name: "systemd quoted dollar kept literal", in: "Environment=\"KEY=old\"\n", key: "KEY", value: "a$b",
			want: "Environment=\"KEY=a$b\"\n", changed: true},
		{name: "crlf endings preserved", in: "KEY=old\r\nOTHER=x\r\n", key: "KEY", value: "new",
			want: "KEY=new\r\nOTHER=x\r\n", changed: true},
		{name: "comments and blanks untouched", in: "# note\n\nKEY=old\nOTHER = 1\n", key: "KEY", value: "new",
			want: "# note\n\nKEY=new\nOTHER = 1\n", changed: true},
		{name: "no final newline preserved", in: "KEY=old", key: "KEY", value: "new",
			want: "KEY=new", changed: true},
		{name: "missing key", in: "OTHER=1\n", key: "KEY", value: "new",
			wantErr: "key not found"},
		{name: "missing key with add", in: "OTHER=1\n", key: "KEY", value: "new", add: true,
			want: "OTHER=1\nKEY=new\n", changed: true},
		{name: "add to empty file", in: "", key: "KEY", value: "new", add: true,
			want: "KEY=new\n", changed: true},
		{name: "add picks systemd format", in: "Environment=OTHER=1\n", key: "KEY", value: "new", add: true,
			want: "Environment=OTHER=1\nEnvironment=KEY=new\n", changed: true},
		{name: "add picks export format", in: "export OTHER=1\n", key: "KEY", value: "new", add: true,
			want: "export OTHER=1\nexport KEY=new\n", changed: true},
		{name: "add to crlf file keeps crlf", in: "OTHER=1\r\n", key: "KEY", value: "new", add: true,
			want: "OTHER=1\r\nKEY=new\r\n", changed: true},
		{name: "duplicate key", in: "KEY=1\nKEY=2\n", key: "KEY", value: "new",
			wantErr: "duplicate key"},
		{name: "duplicate across formats", in: "KEY=1\nEnvironment=KEY=2\n", key: "KEY", value: "new",
			wantErr: "duplicate key"},
		{name: "same value is not a change", in: "KEY=same\n", key: "KEY", value: "same",
			want: "KEY=same\n", changed: false},
		{name: "same quoted value is not a change", in: "KEY=\"same\"\n", key: "KEY", value: "same",
			want: "KEY=\"same\"\n", changed: false},
		{name: "inline comment after unquoted value kept", in: "KEY=old # note\n", key: "KEY", value: "new",
			want: "KEY=new # note\n", changed: true},
		{name: "inline comment after quoted value kept", in: "KEY=\"old\" # note\n", key: "KEY", value: "new",
			want: "KEY=\"new\" # note\n", changed: true},
		{name: "hash inside unquoted value is not a comment", in: "KEY=old\n", key: "KEY", value: "a#b",
			want: "KEY='a#b'\n", changed: true},
		{name: "systemd unquoted trailing space is one assignment", in: "Environment=KEY=old \n", key: "KEY", value: "new",
			want: "Environment=KEY=new \n", changed: true},
		{name: "hash at value start is the value", in: "KEY=#note\n", key: "KEY", value: "x",
			want: "KEY=x\n", changed: true},
		{name: "hash at value start survives a rewrite round trip", in: "KEY=#note\n", key: "KEY", value: "#note",
			want: "KEY='#note'\n", changed: true},
		{name: "systemd multi-assignment quoted is refused", in: "Environment=\"A=1\" \"B=2\"\n", key: "A", value: "new",
			wantErr: "more than one assignment"},
		{name: "systemd multi-assignment unquoted is refused", in: "Environment=A=1 B=2\n", key: "A", value: "new",
			wantErr: "several assignments"},
		{name: "systemd unquoted value with space is refused", in: "Environment=KEY=a b\n", key: "KEY", value: "new",
			wantErr: "several assignments"},
		{name: "systemd percent is escaped", in: "Environment=KEY=old\n", key: "KEY", value: "a%hb",
			want: "Environment=KEY=a%%hb\n", changed: true},
		{name: "systemd quoted percent is escaped", in: "Environment=\"KEY=old\"\n", key: "KEY", value: "50%",
			want: "Environment=\"KEY=50%%\"\n", changed: true},
		{name: "dotenv percent is not escaped", in: "KEY=old\n", key: "KEY", value: "a%b",
			want: "KEY=a%b\n", changed: true},
		{name: "invalid key", in: "KEY=1\n", key: "BAD-KEY", value: "new",
			wantErr: "invalid key"},
		{name: "unterminated quote is refused", in: "KEY=\"old\n", key: "KEY", value: "new",
			wantErr: "cannot parse"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc, err := Parse([]byte(tt.in))
			if err != nil {
				t.Fatal(err)
			}
			changed, err := doc.Set(tt.key, secret.New(tt.value), tt.add)
			if tt.wantErr != "" {
				if err == nil {
					t.Fatalf("Set(%q) succeeded, want error containing %q; got %q", tt.value, tt.wantErr, doc.Bytes())
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Set(%q) error = %q, want %q", tt.value, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if changed != tt.changed {
				t.Errorf("changed = %t, want %t", changed, tt.changed)
			}
			if got := string(doc.Bytes()); got != tt.want {
				t.Errorf("file = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestLookup(t *testing.T) {
	tests := []struct {
		name          string
		in            string
		key           string
		present       bool
		nonEmpty      bool
		wantDuplicate bool
	}{
		{name: "unquoted", in: "KEY=v\n", key: "KEY", present: true, nonEmpty: true},
		{name: "quoted", in: "KEY=\"v\"\n", key: "KEY", present: true, nonEmpty: true},
		{name: "export", in: "export KEY=v\n", key: "KEY", present: true, nonEmpty: true},
		{name: "systemd", in: "Environment=KEY=v\n", key: "KEY", present: true, nonEmpty: true},
		{name: "empty quoted", in: "KEY=\"\"\n", key: "KEY", present: true, nonEmpty: false},
		{name: "empty unquoted", in: "KEY=\n", key: "KEY", present: true, nonEmpty: false},
		{name: "comment is not a key", in: "# KEY=v\n", key: "KEY", present: false, nonEmpty: false},
		{name: "missing", in: "OTHER=1\n", key: "KEY", present: false, nonEmpty: false},
		{name: "duplicate", in: "KEY=1\nKEY=2\n", key: "KEY", present: true, wantDuplicate: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc, err := Parse([]byte(tt.in))
			if err != nil {
				t.Fatal(err)
			}
			present, nonEmpty, err := doc.Lookup(tt.key)
			if tt.wantDuplicate {
				if err == nil || !strings.Contains(err.Error(), "duplicate") {
					t.Fatalf("Lookup error = %v, want duplicate", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if present != tt.present || nonEmpty != tt.nonEmpty {
				t.Errorf("present, nonEmpty = %t, %t; want %t, %t", present, nonEmpty, tt.present, tt.nonEmpty)
			}
		})
	}
}

func TestParseRoundTrip(t *testing.T) {
	for _, in := range []string{
		"a=1\n",
		"a=1",
		"a=1\r\nb=2\r\n",
		"\n",
		"a=1\n\n",
		"",
		"# comment\r\nKEY=v",
	} {
		doc, err := Parse([]byte(in))
		if err != nil {
			t.Fatal(err)
		}
		if got := string(doc.Bytes()); got != in {
			t.Errorf("round trip = %q, want %q", got, in)
		}
	}
}

// Keys caps its initial capacity, so a document far larger than the cap must
// still list every assignment, in file order.
func TestKeysLargeDocument(t *testing.T) {
	var b strings.Builder
	const n = 500
	for i := range n {
		fmt.Fprintf(&b, "K%d=v%d\n", i, i)
	}
	doc, err := Parse([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := doc.Keys()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != n {
		t.Fatalf("Keys() returned %d keys, want %d", len(keys), n)
	}
	for i, k := range keys {
		if k.Name != fmt.Sprintf("K%d", i) || k.Line != i+1 {
			t.Fatalf("key %d = %+v, want K%d on line %d", i, k, i, i+1)
		}
	}
}
