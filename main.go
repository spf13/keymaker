// Command keymaker sets a secret in a config file without ever showing it.
package main

import (
	"context"
	"os"

	"github.com/spf13/keymaker/cmd"
)

func main() {
	os.Exit(run())
}

// run owns every defer; os.Exit skips them, so main must not exit before
// stop has fired.
func run() int {
	ctx, stop := cmd.SignalContext(context.Background())
	defer stop()
	return cmd.Run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
}
