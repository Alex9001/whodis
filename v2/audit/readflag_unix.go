//go:build unix

package audit

import "golang.org/x/sys/unix"

// Avoid blocking if a checked regular file is replaced by a FIFO before open.
const nonblockingReadFlag = unix.O_NONBLOCK

const noFollowFlag = unix.O_NOFOLLOW
