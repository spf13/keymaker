package secret

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"runtime"
	"time"

	"github.com/spf13/keymaker/internal/limitedbuf"
)

// waitDelay bounds how long a canceled subprocess may hold its pipes open.
const waitDelay = 5 * time.Second

// ErrNoClipboard means no clipboard tool is installed.
var ErrNoClipboard = errors.New("no clipboard tool found (wl-copy or xclip)")

// Clip copies the value to the system clipboard. The value reaches the
// clipboard tool on stdin, never as an argument.
func Clip(ctx context.Context, v Value) error {
	name, args, err := clipCommand()
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return context.Cause(ctx)
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = waitDelay
	cmd.Stdin = bytes.NewReader(v.Bytes())
	cmd.Stdout = io.Discard
	stderr := limitedbuf.New(maxDiagBytes)
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w%s", name, err, diag(stderr.Bytes(), v))
	}
	return nil
}

func clipCommand() (string, []string, error) {
	switch runtime.GOOS {
	case "darwin":
		return "pbcopy", nil, nil
	case "windows":
		return "clip", nil, nil
	default:
		if p, err := exec.LookPath("wl-copy"); err == nil {
			return p, nil, nil
		}
		if p, err := exec.LookPath("xclip"); err == nil {
			return p, []string{"-selection", "clipboard"}, nil
		}
		return "", nil, ErrNoClipboard
	}
}

// ClipAvailable reports whether Clip can find a clipboard tool, without
// touching the clipboard.
func ClipAvailable() error {
	_, _, err := clipCommand()
	return err
}
