package secret

import (
	"context"
	"encoding/base64"

	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestValueNeverRenders(t *testing.T) {
	const plain = "hunter2-extra-secret"
	v := New(plain)
	checks := map[string]string{
		"%v":   fmt.Sprintf("%v", v),
		"%s":   fmt.Sprintf("%s", v),
		"%q":   fmt.Sprintf("%q", v),
		"%x":   fmt.Sprintf("%x", v),
		"%+v":  fmt.Sprintf("%+v", v),
		"%#v":  fmt.Sprintf("%#v", v),
		"json": func() string { b, _ := json.Marshal(v); return string(b) }(),
	}
	for name, got := range checks {
		if strings.Contains(got, plain) {
			t.Errorf("%s leaked the value: %q", name, got)
		}
		if !strings.Contains(got, "[redacted]") {
			t.Errorf("%s = %q, want it to say [redacted]", name, got)
		}
	}
}

func TestScrub(t *testing.T) {
	v := New("s3cret")
	if got := Scrub([]byte("error: s3cret rejected"), v); strings.Contains(got, "s3cret") {
		t.Errorf("Scrub left the value in: %q", got)
	}
}

func TestGenerate(t *testing.T) {
	hex64 := regexp.MustCompile(`^[0-9a-f]{64}$`)
	b64 := regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)
	for i := range 5 {
		v, err := Generate("hex:32")
		if err != nil {
			t.Fatal(err)
		}
		if !hex64.Match(v.Bytes()) {
			t.Errorf("hex:32 run %d = %q, want 64 hex chars", i, v.Bytes())
		}
		v2, err := Generate("base64:32")
		if err != nil {
			t.Fatal(err)
		}
		if !b64.Match(v2.Bytes()) {
			t.Errorf("base64:32 run %d = %q, want 44 base64 chars", i, v2.Bytes())
		}
		if v.Equal(v2) {
			t.Errorf("run %d repeated", i)
		}
	}
	for _, bad := range []string{"", "rot13:32", "hex:0", "hex:-4", "hex:abc", "hex:999999", "octal:8"} {
		if _, err := Generate(bad); err == nil {
			t.Errorf("Generate(%q) succeeded, want error", bad)
		}
	}
	v, err := Generate("base64")
	if err != nil {
		t.Fatal(err)
	}
	if got := len(v.Bytes()); got != base64.StdEncoding.EncodedLen(32) {
		t.Errorf("bare base64 length = %d, want %d", got, base64.StdEncoding.EncodedLen(32))
	}
}

func TestFromStdin(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
		err  bool
	}{
		{name: "newline stripped", in: "val\n", want: "val"},
		{name: "crlf stripped", in: "val\r\n", want: "val"},
		{name: "only one ending stripped", in: "val\n\n", want: "val\n"},
		{name: "inner newline kept", in: "a\nb\n", want: "a\nb"},
		{name: "empty", in: "", err: true},
		{name: "just newline", in: "\n", err: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, err := FromStdin(t.Context(), strings.NewReader(tt.in))
			if tt.err {
				if err == nil {
					t.Fatalf("FromStdin(%q) = %q, want error", tt.in, v.Bytes())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if string(v.Bytes()) != tt.want {
				t.Errorf("FromStdin(%q) = %q, want %q", tt.in, v.Bytes(), tt.want)
			}
		})
	}
}

func TestPromptRefusesWithoutTerminal(t *testing.T) {
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Skipf("cannot open a non-terminal file: %v", err)
	}
	defer func() { _ = devNull.Close() }()
	if _, err := Prompt(context.Background(), "KEY", devNull, nil); err == nil {
		t.Fatal("Prompt on a non-terminal succeeded, want refusal")
	}
	if _, err := Prompt(context.Background(), "KEY", nil, nil); err == nil {
		t.Fatal("Prompt with no stdin file succeeded, want refusal")
	}
}

func TestParseSource(t *testing.T) {
	good := map[string]Source{
		"":                    {Kind: FromPrompt},
		"prompt":              {Kind: FromPrompt},
		"-":                   {Kind: FromStdinPipe},
		"op://Prod/api/key":   {Kind: FromOnePassword, Ref: "op://Prod/api/key"},
		"op://Prod/api/s/key": {Kind: FromOnePassword, Ref: "op://Prod/api/s/key"},
		"random":              {Kind: FromRandom, Gen: "hex"},
		"random:base64":       {Kind: FromRandom, Gen: "base64"},
		"random:hex:16":       {Kind: FromRandom, Gen: "hex:16"},
		"random:base64:48":    {Kind: FromRandom, Gen: "base64:48"},
	}
	for spec, want := range good {
		got, err := ParseSource(spec)
		if err != nil || got != want {
			t.Errorf("ParseSource(%q) = %+v, %v; want %+v", spec, got, err, want)
		}
	}
	for _, bad := range []string{"stdin", "hex:32", "random:rot13", "random:hex:0", "random:hex:9999", "op://onlyvault", "file.txt"} {
		if _, err := ParseSource(bad); !errors.Is(err, ErrBadSpec) {
			t.Errorf("ParseSource(%q) error = %v, want ErrBadSpec", bad, err)
		}
	}
}
