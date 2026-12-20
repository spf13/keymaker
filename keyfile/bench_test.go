package keyfile

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/keymaker/secret"
	"github.com/spf13/keymaker/target"
)

func BenchmarkSetLocal(b *testing.B) {
	dir := b.TempDir()
	path := filepath.Join(dir, "app.env")
	var content strings.Builder
	for i := range 50 {
		fmt.Fprintf(&content, "KEY_%02d=value_%02d\n", i, i)
	}
	if err := os.WriteFile(path, []byte(content.String()), 0o600); err != nil {
		b.Fatal(err)
	}
	tgt, err := target.Parse(path)
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	v1 := secret.New("rotated-value-alpha-0123456789")
	v2 := secret.New("rotated-value-beta-9876543210")

	b.ReportAllocs()
	b.ResetTimer()
	i := 0
	for b.Loop() {
		v := v1
		if i&1 == 1 {
			v = v2
		}
		i++
		res, err := Set(ctx, Request{Target: tgt, Key: "KEY_49", Value: v})
		if err != nil {
			b.Fatal(err)
		}
		if res.Backup != "" {
			_ = os.Remove(res.Backup)
		}
	}
}

func BenchmarkSetPreview(b *testing.B) {
	dir := b.TempDir()
	path := filepath.Join(dir, "app.env")
	var content strings.Builder
	for i := range 50 {
		fmt.Fprintf(&content, "KEY_%02d=value_%02d\n", i, i)
	}
	if err := os.WriteFile(path, []byte(content.String()), 0o600); err != nil {
		b.Fatal(err)
	}
	tgt, err := target.Parse(path)
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	v := secret.New("preview-value-0123456789")

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := Set(ctx, Request{Target: tgt, Key: "KEY_49", Value: v, Preview: true}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCheckLocal(b *testing.B) {
	dir := b.TempDir()
	path := filepath.Join(dir, "app.env")
	var content strings.Builder
	for i := range 50 {
		fmt.Fprintf(&content, "KEY_%02d=value_%02d\n", i, i)
	}
	if err := os.WriteFile(path, []byte(content.String()), 0o600); err != nil {
		b.Fatal(err)
	}
	tgt, err := target.Parse(path)
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	if _, err := Set(ctx, Request{Target: tgt, Key: "KEY_49", Value: secret.New("updated")}); err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		res, err := Check(ctx, tgt, "KEY_49")
		if err != nil || !res.Present {
			b.Fatalf("Check = %+v, %v", res, err)
		}
	}
}

func BenchmarkListLocal(b *testing.B) {
	dir := b.TempDir()
	path := filepath.Join(dir, "app.env")
	var content strings.Builder
	content.WriteString("# Service env\n")
	for i := range 200 {
		fmt.Fprintf(&content, "KEY_%03d=value_%03d\n", i, i)
	}
	if err := os.WriteFile(path, []byte(content.String()), 0o600); err != nil {
		b.Fatal(err)
	}
	tgt, err := target.Parse(path)
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		keys, err := List(ctx, tgt)
		if err != nil || len(keys) != 200 {
			b.Fatalf("List = %d, %v", len(keys), err)
		}
	}
}
