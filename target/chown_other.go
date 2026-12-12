//go:build !unix

package target

import "os"

// preserveOwnerFile is a no-op where ownership is not a POSIX uid/gid pair.
func preserveOwnerFile(_ *os.File, _ string) {}
