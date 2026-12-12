//go:build unix

package target

import (
	"context"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestFIFORejectedWithoutHanging(t *testing.T) {
	ctx := context.Background()
	fifo := filepath.Join(t.TempDir(), "pipe.env")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	tgt, err := Parse(fifo)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tgt.Read(ctx); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("Read(fifo) = %v, want not a regular file", err)
	}
	if _, err := tgt.Mode(ctx); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("Mode(fifo) = %v, want not a regular file", err)
	}
	if err := tgt.Write(ctx, []byte("KEY=1\n"), 0o600); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("Write(fifo) = %v, want not a regular file", err)
	}
}
