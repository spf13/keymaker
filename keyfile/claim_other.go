//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly || illumos)

package keyfile

import "os"

// removeClaimUnlocked leaves the claimed file in place: without flock and
// O_NOFOLLOW there is no way to prove the name still reaches the claim's empty
// inode at the moment of the unlink, so removing it could delete a competing
// writer's key. The leftover empty file is reported by the next read instead.
func removeClaimUnlocked(_ string, _ os.FileInfo) {}
