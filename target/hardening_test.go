package target

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestTargetParseAndUnitHardening(t *testing.T) {
	for _, bad := range []string{
		"host:/a\x00b",
		"/local/a\x00b",
		"host:/a\nb",
		"user@:/etc/a",
		"a@@b:/etc/a",
		"user@-oProxyCommand=evil:/etc/a",
	} {
		if _, err := Parse(bad); !errors.Is(err, ErrBadTarget) {
			t.Errorf("Parse(%q) = %v, want ErrBadTarget", bad, err)
		}
	}

	tgt, _ := Parse("/tmp/unused.env")
	for _, badUnit := range []string{"-f", "--root=/evil", "--help", "", "a b", "a;id"} {
		if _, err := tgt.Restart(context.Background(), badUnit); !errors.Is(err, ErrBadUnit) {
			t.Errorf("Restart(%q) = %v, want ErrBadUnit", badUnit, err)
		}
	}
}

func TestParseModeHardening(t *testing.T) {
	for _, good := range []struct {
		in   string
		want os.FileMode
	}{
		{"600\n", 0o600},
		{"0644", 0o644},
		{"100640\n", 0o640},
		{"4755", 0o755},
	} {
		got, err := parseMode([]byte(good.in))
		if err != nil || got != good.want {
			t.Errorf("parseMode(%q) = %o, %v; want %o", good.in, got, err, good.want)
		}
	}
	for _, bad := range []string{"", "garbage0644", "0888", "1234567", "-600", "600 600"} {
		if got, err := parseMode([]byte(bad)); err == nil {
			t.Errorf("parseMode(%q) = %o, want error", bad, got)
		}
	}
}

func TestLocalFileAndSymlinkHardening(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	t.Run("directory rejected by Read, Mode, Write", func(t *testing.T) {
		tgt, _ := Parse(dir)
		if _, err := tgt.Read(ctx); err == nil {
			t.Error("Read(dir) succeeded")
		}
		if _, err := tgt.Mode(ctx); err == nil {
			t.Error("Mode(dir) succeeded")
		}
		if err := tgt.Write(ctx, []byte("KEY=1\n"), 0o600); err == nil {
			t.Error("Write(dir) succeeded")
		}
	})

	t.Run("oversized file rejected", func(t *testing.T) {
		huge := filepath.Join(dir, "huge.env")
		f, err := os.Create(huge)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(maxFileBytes + 1); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		_ = f.Close()
		tgt, _ := Parse(huge)
		if _, err := tgt.Read(ctx); err == nil || !strings.Contains(err.Error(), "maximum size") {
			t.Fatalf("Read(huge) = %v, want maximum size error", err)
		}
	})

	t.Run("glob metacharacters in filename work with Backups", func(t *testing.T) {
		for _, name := range []string{"app[1].env", "app[bad.env"} {
			p := filepath.Join(dir, name)
			if err := os.WriteFile(p, []byte("KEY=1\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			tgt, err := Parse(p)
			if err != nil {
				t.Fatal(err)
			}
			bak, err := tgt.Backup(ctx, []byte("KEY=1\n"))
			if err != nil {
				t.Fatalf("Backup(%q): %v", name, err)
			}
			list, err := tgt.Backups(ctx)
			if err != nil {
				t.Fatalf("Backups(%q): %v", name, err)
			}
			if len(list) != 1 || list[0] != bak {
				t.Fatalf("Backups(%q) = %v, want [%s]", name, list, bak)
			}
		}
	})

	t.Run("symlink to regular file updates target and preserves symlink", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			return
		}
		realPath := filepath.Join(dir, "real.env")
		linkPath := filepath.Join(dir, "link.env")
		if err := os.WriteFile(realPath, []byte("KEY=old\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realPath, linkPath); err != nil {
			t.Fatal(err)
		}
		tgt, _ := Parse(linkPath)
		if err := tgt.Write(ctx, []byte("KEY=new\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		lfi, err := os.Lstat(linkPath)
		if err != nil || lfi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("symlink was replaced instead of resolved: %v", lfi)
		}
		data, _ := os.ReadFile(realPath)
		if string(data) != "KEY=new\n" {
			t.Fatalf("real file = %q", data)
		}
		fi, _ := os.Stat(realPath)
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("real file mode = %o, want 0600", fi.Mode().Perm())
		}
	})

	t.Run("broken symlink and symlink loop rejected", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			return
		}
		broken := filepath.Join(dir, "broken.env")
		if err := os.Symlink(filepath.Join(dir, "nonexistent.env"), broken); err != nil {
			t.Fatal(err)
		}
		tgt, _ := Parse(broken)
		if err := tgt.Write(ctx, []byte("KEY=1\n"), 0o600); err == nil {
			t.Error("Write(broken symlink) succeeded")
		}
		// Ensure the broken symlink was NOT clobbered into a regular file.
		if lfi, err := os.Lstat(broken); err != nil || lfi.Mode()&os.ModeSymlink == 0 {
			t.Errorf("broken symlink altered: %v, %v", lfi, err)
		}

		loopA := filepath.Join(dir, "loopA.env")
		loopB := filepath.Join(dir, "loopB.env")
		_ = os.Symlink(loopB, loopA)
		_ = os.Symlink(loopA, loopB)
		loopTgt, _ := Parse(loopA)
		if _, err := loopTgt.Read(ctx); err == nil {
			t.Error("Read(symlink loop) succeeded")
		}
		if err := loopTgt.Write(ctx, []byte("KEY=1\n"), 0o600); err == nil {
			t.Error("Write(symlink loop) succeeded")
		}
	})

	t.Run("canceled context refused on local Target methods", func(t *testing.T) {
		p := filepath.Join(dir, "cancel.env")
		if err := os.WriteFile(p, []byte("KEY=1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		tgt, _ := Parse(p)
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := tgt.Read(cctx); !errors.Is(err, context.Canceled) {
			t.Errorf("Read = %v", err)
		}
		if _, err := tgt.ReadFile(cctx, p); !errors.Is(err, context.Canceled) {
			t.Errorf("ReadFile = %v", err)
		}
		if _, err := tgt.Mode(cctx); !errors.Is(err, context.Canceled) {
			t.Errorf("Mode = %v", err)
		}
		if err := tgt.Write(cctx, []byte("KEY=2\n"), 0o600); !errors.Is(err, context.Canceled) {
			t.Errorf("Write = %v", err)
		}
		if _, err := tgt.Backup(cctx, []byte("KEY=1\n")); !errors.Is(err, context.Canceled) {
			t.Errorf("Backup = %v", err)
		}
		if _, err := tgt.Backups(cctx); !errors.Is(err, context.Canceled) {
			t.Errorf("Backups = %v", err)
		}
	})
}

func TestScrubRemoteDiagEdgeCases(t *testing.T) {
	const sec = "S3NT1NEL-998877"
	cases := []struct {
		name   string
		data   string
		stderr string
	}{
		{"CRLF echoed without CR", "KEY=" + sec + "\r\nOTHER=1\r\n", "err: KEY=" + sec},
		{"bare secret echoed", "KEY=\"" + sec + "\" # note\n", "rejected value " + sec + " on remote"},
		{"systemd quoted bare secret echoed", "Environment=\"KEY=" + sec + "\"\n", "bad: " + sec},
		{"systemd unquoted bare secret echoed", "Environment=KEY=" + sec + "\n", "bad: " + sec},
		{"escaped quote secret echoed unescaped", "KEY=\"ab\\\"" + sec + "\"\n", "bad: ab\"" + sec},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := scrubRemoteDiag([]byte(tc.stderr), []byte(tc.data))
			if strings.Contains(got, sec) {
				t.Errorf("scrubRemoteDiag leaked secret: %q", got)
			}
			if !strings.Contains(got, "[redacted]") {
				t.Errorf("scrubRemoteDiag missing [redacted]: %q", got)
			}
		})
	}
}

func TestReplacePairIntoPreSizesAndClearsPrevious(t *testing.T) {
	old := make([]byte, 0, 80)
	backing := old[:cap(old)]
	for i := range backing {
		backing[i] = 'S'
	}
	src := []byte(strings.Repeat(`a\"b\\`, 40)) // 240 bytes
	got := replacePairInto(old, src, '"')
	for i, b := range backing {
		if b != 0 {
			t.Fatalf("previous backing array not zeroed at index %d: %q", i, b)
		}
	}
	if cap(got) != len(src) {
		t.Fatalf("cap(got) = %d, want exact pre-size %d", cap(got), len(src))
	}
	want := bytes.ReplaceAll(src, []byte(`\"`), []byte(`"`))
	if !bytes.Equal(got, want) {
		t.Fatalf("got len %d, want len %d", len(got), len(want))
	}
	if len(replacePairInto(got, nil, '"')) != 0 {
		t.Fatal("expected empty output for nil src")
	}
}

func TestScrubRemoteDiagLargeEscapedSecret(t *testing.T) {
	small := strings.Repeat(`x\"y\\`, 14) // 84 bytes (>64B stack buffer)
	large := strings.Repeat(`a\"b\\`, 40) // 240 bytes (forces growth)
	unescapedLarge := strings.Repeat("a\"b\\", 40)
	unescapedSmall := strings.Repeat("x\"y\\", 14)
	data := []byte("SMALL=\"" + small + "\"\nLARGE=\"" + large + "\"\n")
	stderr := []byte("err: " + unescapedSmall + " and " + unescapedLarge)

	got := scrubRemoteDiag(stderr, data)
	if strings.Contains(got, unescapedSmall) || strings.Contains(got, unescapedLarge) {
		t.Fatalf("scrubRemoteDiag leaked secret: %q", got)
	}
	if strings.Count(got, "[redacted]") != 2 {
		t.Fatalf("scrubRemoteDiag = %q, want 2 [redacted] markers", got)
	}

	singleData := []byte("KEY=\"" + large + "\"\n")
	singleStderr := []byte("err: " + unescapedLarge)
	// Expected: 2 heap allocs for escBuf1/escBuf2 + 1 ReplaceAll + 1 string(buf) = 4.
	if allocs := testing.AllocsPerRun(20, func() {
		out := scrubRemoteDiag(singleStderr, singleData)
		if !strings.Contains(out, "[redacted]") || strings.Contains(out, unescapedLarge) {
			t.Fatalf("unexpected scrub output: %q", out)
		}
	}); allocs > 5 {
		t.Fatalf("scrubRemoteDiag allocs = %v, want <= 5 (no intermediate growth copies)", allocs)
	}
}
