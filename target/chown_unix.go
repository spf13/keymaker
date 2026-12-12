//go:build unix

package target

import (
	"os"
	"syscall"
)

// preserveOwnerFile copies the owning uid/gid of the file being replaced onto
// the open temp file that will replace it. keymaker is often run under sudo on
// a file owned by a service user; without this, the atomic rename would hand
// the secret file to root and break the service that reads it. Best effort:
// a failure to chown is ignored, the rename then either preserves the
// caller's own ownership or fails loudly.
func preserveOwnerFile(tmp *os.File, path string) {
	fi, err := os.Stat(path)
	if err != nil {
		return
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return
	}
	_ = tmp.Chown(int(st.Uid), int(st.Gid))
}
