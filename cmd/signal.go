package cmd

import (
	"context"
	"os"
	"os/signal"
	"sync"
	"syscall"
)

// SignalError is the context cause when SIGINT or SIGTERM stops a command.
type SignalError struct{ Signal os.Signal }

func (e SignalError) Error() string { return "interrupted by " + e.Signal.String() }

// ExitCode is 130 for SIGINT and 143 for SIGTERM, the shell convention.
func (e SignalError) ExitCode() int {
	if e.Signal == syscall.SIGTERM {
		return 143
	}
	return 130
}

// SignalContext returns a context canceled, with a SignalError cause, by the
// first SIGINT or SIGTERM. Commands see the cancellation through
// cmd.Context() and unwind normally, so the terminal is always restored.
// The returned stop function is idempotent.
func SignalContext(parent context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancelCause(parent)
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		defer signal.Stop(sigs)
		select {
		case s := <-sigs:
			cancel(SignalError{Signal: s})
		case <-done:
		case <-ctx.Done():
		}
	}()
	var once sync.Once
	return ctx, func() {
		once.Do(func() {
			signal.Stop(sigs)
			close(done)
			cancel(context.Canceled)
		})
	}
}
