//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly || illumos)

package keyfile

import "context"

// lockFileProcess is a no-op on platforms without POSIX flock; local
// concurrency on those platforms is serialized in-process only.
func lockFileProcess(_ context.Context, _ string) (func(), error) {
	return func() {}, nil
}
