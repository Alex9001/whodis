//go:build linux || darwin || freebsd

package whodis

import (
	"golang.org/x/sys/unix"
	"testing"
)

func TestBootstrapRejectsFIFO(t *testing.T) {
	cache := newBootstrapCache(t.TempDir())
	if err := unix.Mkfifo(cache.path(bootstrapDNS), 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok := cache.read(bootstrapDNS); ok {
		t.Fatal("accepted FIFO")
	}
}
