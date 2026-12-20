package target

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildBenchEnvData(lines int) []byte {
	var b strings.Builder
	b.WriteString("# Service environment configuration\n")
	for i := range lines {
		switch i % 4 {
		case 0:
			fmt.Fprintf(&b, "APP_KEY_%04d=plain_secret_value_%04d_abcdef0123456789\n", i, i)
		case 1:
			fmt.Fprintf(&b, "APP_KEY_%04d=\"quoted secret \\\"%04d\\\" value\"\n", i, i)
		case 2:
			fmt.Fprintf(&b, "export APP_KEY_%04d='single quoted secret %04d'\n", i, i)
		case 3:
			fmt.Fprintf(&b, "Environment=\"APP_KEY_%04d=systemd secret %04d\"\n", i, i)
		}
	}
	return []byte(b.String())
}

func buildBenchProbeOutput(entries int) []byte {
	var b strings.Builder
	for i := range entries {
		if i%7 == 0 {
			fmt.Fprintf(&b, "R\t~/.config/service%02d/secrets.env\n", i)
		} else {
			fmt.Fprintf(&b, "F\t0600\t~/.config/service%02d/app.env\n", i)
		}
	}
	return []byte(b.String())
}

func BenchmarkParseTarget(b *testing.B) {
	specs := []string{
		"deploy@web01.example.com:/etc/app/prod.env",
		"user@[2001:db8::1]:/srv/app/.env",
		"/etc/myapp/secrets.env",
		`C:\secrets\app.env`,
	}
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		if _, err := Parse(specs[i%len(specs)]); err != nil {
			b.Fatal(err)
		}
		i++
	}
}

func BenchmarkValidHost(b *testing.B) {
	hosts := []string{
		"web01.example.com",
		"deploy@app-server-02.internal",
		"admin@[2001:db8::1]",
		"host_1",
	}
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		if err := ValidHost(hosts[i%len(hosts)]); err != nil {
			b.Fatal(err)
		}
		i++
	}
}

func BenchmarkValidPattern(b *testing.B) {
	patterns := []string{
		"~/.env",
		"~/.config/*.env",
		"/etc/systemd/system/*.d/override.conf",
		"~/.secrets/prod-*.env",
	}
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		if err := validPattern(patterns[i%len(patterns)]); err != nil {
			b.Fatal(err)
		}
		i++
	}
}

func BenchmarkParseProbe(b *testing.B) {
	out := buildBenchProbeOutput(50)
	b.SetBytes(int64(len(out)))
	b.ReportAllocs()
	for b.Loop() {
		found, skipped, err := parseProbe("web01.example.com", out)
		if err != nil || len(found) == 0 || len(skipped) == 0 {
			b.Fatalf("parseProbe = %d, %d, %v", len(found), len(skipped), err)
		}
	}
}

func BenchmarkScrubRemoteDiagNoMatch(b *testing.B) {
	data := buildBenchEnvData(200)
	stderr := []byte("ssh: connect to host web01.example.com port 22: Connection timed out while reading config\n")
	b.ReportAllocs()
	for b.Loop() {
		s := scrubRemoteDiag(stderr, data)
		if s == "" {
			b.Fatal("empty")
		}
	}
}

func BenchmarkScrubRemoteDiagMatch(b *testing.B) {
	data := buildBenchEnvData(200)
	stderr := []byte("remote error: failed near plain_secret_value_0100_abcdef0123456789 and quoted secret \"0101\" value\n")
	b.ReportAllocs()
	for b.Loop() {
		s := scrubRemoteDiag(stderr, data)
		if s == "" {
			b.Fatal("empty")
		}
	}
}

func BenchmarkReadLocal(b *testing.B) {
	dir := b.TempDir()
	path := filepath.Join(dir, "app.env")
	data := buildBenchEnvData(400)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		b.Fatal(err)
	}
	tgt, err := Parse(path)
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		f, err := tgt.Read(ctx)
		if err != nil || len(f.Data) != len(data) {
			b.Fatalf("Read = %d, %v", len(f.Data), err)
		}
	}
}
