//go:build unix

package whodis

import "golang.org/x/sys/unix"

// Avoid blocking on a FIFO or following a symlink swapped in after Lstat.
const bootstrapReadFlags = unix.O_NONBLOCK | unix.O_NOFOLLOW
