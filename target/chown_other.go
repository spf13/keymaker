//go:build !unix

package target

// preserveOwner is a no-op where ownership is not a POSIX uid/gid pair.
func preserveOwner(_, _ string) {}
