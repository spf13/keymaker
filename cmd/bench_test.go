package cmd

import (
	"fmt"
	"testing"

	"github.com/spf13/keymaker/confedit"
)

func buildBenchKeys(n int) []confedit.Key {
	keys := make([]confedit.Key, n)
	for i := range n {
		keys[i] = confedit.Key{
			Name: fmt.Sprintf("SERVICE_%03d_API_TOKEN", i),
			Line: i + 1,
		}
	}
	keys[n-1].Name = "DATABASE_PRIMARY_PASSWORD"
	return keys
}

func BenchmarkCloseKeys(b *testing.B) {
	keys := buildBenchKeys(200)
	b.ReportAllocs()
	for b.Loop() {
		near := closeKeys(keys, "DATABASE_PRIMARY_PASSWROD")
		if len(near) != 1 {
			b.Fatalf("closeKeys = %+v", near)
		}
	}
}

func BenchmarkLevenshtein(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if d := editDistance("DATABASE_PRIMARY_PASSWORD", "DATABASE_PRIMARY_PASSWROD", 0, false); d != 2 {
			b.Fatalf("editDistance = %d, want 2", d)
		}
	}
}
