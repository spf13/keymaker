package confedit

import (
	"fmt"
	"strings"
	"testing"

	"github.com/spf13/keymaker/secret"
)

func buildBenchConfig(lines int) []byte {
	var b strings.Builder
	b.WriteString("# Application environment config\n")
	for i := range lines {
		switch i % 4 {
		case 0:
			fmt.Fprintf(&b, "KEY_%04d=plain_value_%04d # inline comment\n", i, i)
		case 1:
			fmt.Fprintf(&b, "KEY_%04d=\"quoted value %04d\"\n", i, i)
		case 2:
			fmt.Fprintf(&b, "export KEY_%04d='single quoted %04d'\n", i, i)
		case 3:
			fmt.Fprintf(&b, "Environment=\"KEY_%04d=systemd value %04d\"\n", i, i)
		}
	}
	return []byte(b.String())
}

func BenchmarkValidateKey(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if err := ValidateKey("DATABASE_PRIMARY_AUTH_TOKEN_V2"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParse(b *testing.B) {
	data := buildBenchConfig(200)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		doc, err := Parse(data)
		if err != nil {
			b.Fatal(err)
		}
		_ = doc
	}
}

func BenchmarkFind(b *testing.B) {
	data := buildBenchConfig(200)
	doc, err := Parse(data)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		k, err := doc.Find("KEY_0199")
		if err != nil || k.Line == 0 {
			b.Fatalf("Find = %+v, %v", k, err)
		}
	}
}

func BenchmarkLookup(b *testing.B) {
	data := buildBenchConfig(200)
	doc, err := Parse(data)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		present, nonEmpty, err := doc.Lookup("KEY_0150")
		if err != nil || !present || !nonEmpty {
			b.Fatalf("Lookup = %v, %v, %v", present, nonEmpty, err)
		}
	}
}

func BenchmarkSetUpdate(b *testing.B) {
	data := buildBenchConfig(200)
	doc, err := Parse(data)
	if err != nil {
		b.Fatal(err)
	}
	v1 := secret.New(`rotated "secret" value \ with escapes`)
	v2 := secret.New(`rotated "secret" value \ other escapes`)
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		v := v1
		if i&1 == 1 {
			v = v2
		}
		i++
		if _, err := doc.Set("KEY_0199", v, false); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSetAndBytes(b *testing.B) {
	data := buildBenchConfig(200)
	v := secret.New("new-rotated-secret-value-0123456789abcdef")
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		doc, err := Parse(data)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := doc.Set("KEY_0199", v, false); err != nil {
			b.Fatal(err)
		}
		out := doc.Bytes()
		if len(out) == 0 {
			b.Fatal("empty output")
		}
	}
}

func BenchmarkSetCreate(b *testing.B) {
	data := buildBenchConfig(200)
	v := secret.New("created-secret-value-0123456789abcdef")
	b.ReportAllocs()
	for b.Loop() {
		doc, err := Parse(data)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := doc.Set("BRAND_NEW_KEY", v, true); err != nil {
			b.Fatal(err)
		}
	}
}

func buildBenchMixedConfig(lines int) []byte {
	var b strings.Builder
	b.WriteString("# Service configuration\r\n\r\n")
	for i := range lines {
		switch i % 6 {
		case 0:
			fmt.Fprintf(&b, "# Section %04d comment line describing service parameters\r\n", i)
		case 1:
			fmt.Fprintf(&b, "KEY_%04d=plain_value_%04d # inline comment\r\n", i, i)
		case 2:
			fmt.Fprintf(&b, "KEY_%04d=\"quoted value %04d\"\r\n", i, i)
		case 3:
			fmt.Fprintf(&b, "export KEY_%04d='single quoted %04d'\r\n", i, i)
		case 4:
			fmt.Fprintf(&b, "Environment=\"KEY_%04d=systemd value %04d\"\r\n", i, i)
		case 5:
			b.WriteString("\r\n")
		}
	}
	return []byte(b.String())
}

func BenchmarkKeys(b *testing.B) {
	data := buildBenchConfig(200)
	doc, err := Parse(data)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		keys, err := doc.Keys()
		if err != nil || len(keys) != 200 {
			b.Fatalf("Keys = %d, %v", len(keys), err)
		}
	}
}

func BenchmarkParseLarge(b *testing.B) {
	data := buildBenchMixedConfig(1000)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		doc, err := Parse(data)
		if err != nil {
			b.Fatal(err)
		}
		_ = doc
	}
}

func BenchmarkSetMixedWorkflow(b *testing.B) {
	data := buildBenchMixedConfig(500)
	v := secret.New("rotated-secret-value-0123456789abcdef")
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		doc, err := Parse(data)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := doc.Find("KEY_0496"); err != nil {
			b.Fatal(err)
		}
		if _, err := doc.Set("KEY_0496", v, true); err != nil {
			b.Fatal(err)
		}
		out := doc.Bytes()
		if len(out) == 0 {
			b.Fatal("empty output")
		}
	}
}
