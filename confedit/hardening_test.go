package confedit

import (
	"errors"
	"strings"
	"testing"

	"github.com/spf13/keymaker/secret"
)

func TestHardeningParserAndEncoding(t *testing.T) {
	t.Run("Parse rejects NUL byte", func(t *testing.T) {
		_, err := Parse([]byte("KEY=val\x00corrupt\n"))
		if !errors.Is(err, ErrUnparsable) {
			t.Fatalf("Parse NUL err = %v, want ErrUnparsable", err)
		}
	})

	t.Run("Set rejects NUL byte in value", func(t *testing.T) {
		doc, err := Parse([]byte("KEY=old\n"))
		if err != nil {
			t.Fatal(err)
		}
		_, err = doc.Set("KEY", secret.New("ab\x00cd"), false)
		if !errors.Is(err, ErrUnencodable) {
			t.Fatalf("Set NUL err = %v, want ErrUnencodable", err)
		}
	})

	t.Run("bare CR inside assignment line refused", func(t *testing.T) {
		for _, in := range []string{
			"KEY=a\rKEY=b\n",
			"export KEY=a\rKEY=b\n",
			"Environment=KEY=a\rKEY=b\n",
			"Environment=\"KEY=a\rKEY=b\"\n",
		} {
			doc, err := Parse([]byte(in))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := doc.Find("KEY"); !errors.Is(err, ErrUnparsable) {
				t.Errorf("Find(%q) = %v, want ErrUnparsable", in, err)
			}
		}
	})

	t.Run("Environment double-quoted round-trips tricky inner values", func(t *testing.T) {
		cases := []string{
			`'unterminated`,
			`'a' b`,
			`a # not a comment`,
			`has "quotes" and \backslash\`,
			`50% and $VAR and 'quote'`,
		}
		for _, val := range cases {
			doc, err := Parse([]byte("Environment=\"KEY=old\"  \n"))
			if err != nil {
				t.Fatal(err)
			}
			changed, err := doc.Set("KEY", secret.New(val), false)
			if err != nil || !changed {
				t.Fatalf("Set(%q) = %v, %v", val, changed, err)
			}
			out := doc.Bytes()
			if !strings.HasSuffix(string(out), "\"  \n") {
				t.Errorf("trailing whitespace lost: %q", out)
			}
			doc2, err := Parse(out)
			if err != nil {
				t.Fatalf("re-parse(%q) failed: %v", out, err)
			}
			changed2, err := doc2.Set("KEY", secret.New(val), false)
			if err != nil || changed2 {
				t.Fatalf("idempotence failed for %q: changed=%v err=%v out=%q", val, changed2, err, out)
			}
		}
	})

	t.Run("Environment single-quoted wrapper supported and promoted", func(t *testing.T) {
		doc, err := Parse([]byte("Environment='KEY=old val'\n"))
		if err != nil {
			t.Fatal(err)
		}
		changed, err := doc.Set("KEY", secret.New("new val"), false)
		if err != nil || !changed {
			t.Fatalf("Set = %v, %v", changed, err)
		}
		if got := string(doc.Bytes()); got != "Environment='KEY=new val'\n" {
			t.Errorf("got %q", got)
		}
		// Value with single quote promotes to double-quoted outer wrapper.
		changed, err = doc.Set("KEY", secret.New("it's new"), false)
		if err != nil || !changed {
			t.Fatalf("Set promote = %v, %v", changed, err)
		}
		if got := string(doc.Bytes()); got != "Environment=\"KEY=it's new\"\n" {
			t.Errorf("promoted = %q", got)
		}
	})

	t.Run("Environment unquoted promotes to outer double quotes when value needs quoting", func(t *testing.T) {
		doc, err := Parse([]byte("Environment=KEY=old\n"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := doc.Set("KEY", secret.New("a b"), false); err != nil {
			t.Fatal(err)
		}
		out := doc.Bytes()
		if string(out) != "Environment=\"KEY=a b\"\n" {
			t.Fatalf("got %q, want Environment=\"KEY=a b\"\\n", out)
		}
		doc2, err := Parse(out)
		if err != nil {
			t.Fatal(err)
		}
		if k, err := doc2.Find("KEY"); err != nil || k.Line != 1 || k.Empty {
			t.Fatalf("Find after promote = %+v, %v", k, err)
		}
	})

	t.Run("Environment create with spaces wraps in outer double quotes", func(t *testing.T) {
		doc, err := Parse([]byte("Environment=OTHER=1\n"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := doc.Set("KEY", secret.New("a b %h"), true); err != nil {
			t.Fatal(err)
		}
		out := string(doc.Bytes())
		want := "Environment=OTHER=1\nEnvironment=\"KEY=a b %%h\"\n"
		if out != want {
			t.Fatalf("got %q, want %q", out, want)
		}
	})

	t.Run("shell metacharacters quoted and single-quote plus backtick refused", func(t *testing.T) {
		for _, val := range []string{"a;whoami", "a|b", "a&b", "`id`", "a>b", "a(b)"} {
			doc, _ := Parse([]byte("export KEY=old\n"))
			if _, err := doc.Set("KEY", secret.New(val), false); err != nil {
				t.Fatalf("Set(%q) failed: %v", val, err)
			}
			want := "export KEY='" + val + "'\n"
			if got := string(doc.Bytes()); got != want {
				t.Errorf("Set(%q) = %q, want %q", val, got, want)
			}
		}
		doc, _ := Parse([]byte("export KEY=\"old\"\n"))
		if _, err := doc.Set("KEY", secret.New("`id`"), false); err != nil {
			t.Fatal(err)
		}
		if got := string(doc.Bytes()); got != "export KEY='`id`'\n" {
			t.Errorf("backtick in double-quoted line = %q, want single-quoted", got)
		}
		doc2, _ := Parse([]byte("export KEY=old\n"))
		if _, err := doc2.Set("KEY", secret.New("it's `id`"), false); !errors.Is(err, ErrUnencodable) {
			t.Errorf("single quote + backtick err = %v, want ErrUnencodable", err)
		}
	})

	t.Run("export with extra whitespace preserved", func(t *testing.T) {
		doc, _ := Parse([]byte("export  \t KEY=old\n"))
		if _, err := doc.Set("KEY", secret.New("new"), false); err != nil {
			t.Fatal(err)
		}
		if got := string(doc.Bytes()); got != "export  \t KEY=new\n" {
			t.Errorf("got %q", got)
		}
	})
}
