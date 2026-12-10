//go:build !unix

package audit

// Avoid blocking if a checked regular file is replaced by a FIFO before open.
const nonblockingReadFlag = 0

const noFollowFlag = 0
