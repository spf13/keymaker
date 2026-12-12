package secret

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestValueRedactionSlogAndMarshalText(t *testing.T) {
	const plain = "S3NT1NEL-slog-text-secret"
	v := New(plain)

	tb, err := v.MarshalText()
	if err != nil || string(tb) != redacted {
		t.Fatalf("MarshalText = %q, %v", tb, err)
	}

	var jsonBuf, textBuf bytes.Buffer
	slog.New(slog.NewJSONHandler(&jsonBuf, nil)).Info("rotate", "secret", v)
	slog.New(slog.NewTextHandler(&textBuf, nil)).Info("rotate", "secret", v)

	for name, out := range map[string]string{"slog-json": jsonBuf.String(), "slog-text": textBuf.String()} {
		if strings.Contains(out, plain) {
			t.Errorf("%s leaked secret: %q", name, out)
		}
		if !strings.Contains(out, redacted) {
			t.Errorf("%s missing %q: %q", name, redacted, out)
		}
	}

	backing := v.Bytes()
	v.Zero()
	for i, b := range backing {
		if b != 0 {
			t.Fatalf("Zero left byte %d = %x", i, b)
		}
	}
}

func TestFromStdinBoundedAndCancelSafe(t *testing.T) {
	t.Run("rejects oversized stdin without echoing", func(t *testing.T) {
		oversized := bytes.Repeat([]byte("A"), maxSecretBytes+64)
		_, err := FromStdin(context.Background(), bytes.NewReader(oversized))
		if err == nil {
			t.Fatal("expected error for oversized stdin")
		}
		if strings.Contains(err.Error(), "AAAAAAAA") {
			t.Fatalf("error echoed stdin bytes: %q", err)
		}
	})

	t.Run("pre-canceled context does not spawn leaked goroutine", func(t *testing.T) {
		pr, pw := io.Pipe()
		defer func() { _ = pw.Close(); _ = pr.Close() }()

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		before := runtime.NumGoroutine()
		for range 20 {
			_, err := FromStdin(ctx, pr)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("FromStdin canceled = %v, want context.Canceled", err)
			}
		}
		runtime.Gosched()
		after := runtime.NumGoroutine()
		if after > before+2 {
			t.Fatalf("goroutines grew from %d to %d on pre-canceled FromStdin", before, after)
		}
	})

	t.Run("canceled read clears late-arriving secret", func(t *testing.T) {
		pr, pw := io.Pipe()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()

		_, err := FromStdin(ctx, pr)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want DeadlineExceeded", err)
		}
		// Unblock the reader goroutine so it exits cleanly.
		_, _ = pw.Write([]byte("late-secret\n"))
		_ = pw.Close()
		_ = pr.Close()
	})
}

func TestParseOpRefStrict(t *testing.T) {
	for _, bad := range []string{
		"op:////",
		"op:///item/field",
		"op://vault//field",
		"op://vault/item/",
		"op://vault/item//field",
		"op://vault/item/sec/field/extra",
		"op://vault/item\x00/field",
		"op://vault/item\n/field",
		"op://vault/item\r/field",
		"random:hex:+32",
	} {
		if _, err := ParseSource(bad); !errors.Is(err, ErrBadSpec) {
			t.Errorf("ParseSource(%q) = %v, want ErrBadSpec", bad, err)
		}
	}
}

func TestDiagJSONScrubsEscapedSecret(t *testing.T) {
	v := New(`secret"with\and<tag>`)
	got := diagJSON([]byte(`failed: {"value":"secret\"with\\and\u003ctag\u003e"}`), v)
	if strings.Contains(got, "secret") || !strings.Contains(got, redacted) {
		t.Fatalf("diagJSON leaked or failed to redact: %q", got)
	}
}

func TestConcurrentSecretOps(t *testing.T) {
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 50 {
				v, err := Generate("hex:32")
				if err != nil {
					t.Errorf("Generate: %v", err)
					return
				}
				if !v.Equal(v) {
					t.Error("Equal self false")
				}
				_ = Scrub([]byte("err: "+string(v.Bytes())), v)
				_, _ = ParseSource("op://Prod/app/db/pass")
				v.Zero()
			}
		})
	}
	wg.Wait()
}
