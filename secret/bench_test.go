package secret

import (
	"testing"
)

func BenchmarkGenerateHex32(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		v, err := Generate("hex:32")
		if err != nil {
			b.Fatal(err)
		}
		v.Zero()
	}
}

func BenchmarkGenerateBase64_32(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		v, err := Generate("base64:32")
		if err != nil {
			b.Fatal(err)
		}
		v.Zero()
	}
}

func BenchmarkScrubNoMatch(b *testing.B) {
	v := New("S3NT1NEL-super-secret-token-value-1234567890")
	diag := []byte("ssh: connect to host web01.internal port 22: Permission denied (publickey).\n")
	b.ReportAllocs()
	for b.Loop() {
		s := Scrub(diag, v)
		if s == "" {
			b.Fatal("empty")
		}
	}
}

func BenchmarkScrubMatch(b *testing.B) {
	v := New("S3NT1NEL-super-secret-token-value-1234567890")
	diag := []byte("remote error: invalid token S3NT1NEL-super-secret-token-value-1234567890 rejected\n")
	b.ReportAllocs()
	for b.Loop() {
		s := Scrub(diag, v)
		if s == "" {
			b.Fatal("empty")
		}
	}
}

func BenchmarkParseSource(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ParseSource("op://Production/database/credentials/password"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkValueEqual(b *testing.B) {
	a := New("S3NT1NEL-super-secret-token-value-1234567890")
	c := New("S3NT1NEL-super-secret-token-value-1234567890")
	b.ReportAllocs()
	for b.Loop() {
		if !a.Equal(c) {
			b.Fatal("expected equal")
		}
	}
}
