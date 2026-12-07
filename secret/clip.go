package secret

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"runtime"
)

// Clip copies the value to the system clipboard. The value reaches the
// clipboard tool on stdin, never as an argument.
func Clip(ctx context.Context, v Value) error {
	name, args, err := clipCommand()
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = bytes.NewReader(v.Bytes())
	cmd.Stdout = io.Discard
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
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
		return "", nil, errors.New("no clipboard tool found; install wl-clipboard (Wayland) or xclip (X11)")
	}
}
