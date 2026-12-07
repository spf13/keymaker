// Command rotkey sets a secret in a config file without ever showing it.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/rotkey/cmd"
)

func main() {
	os.Exit(run())
}

// run owns every defer; os.Exit skips them, so main must not return before
// stop has fired.
func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := cmd.NewRootCmd().ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "rotkey:", err)
		return 1
	}
	return 0
}
