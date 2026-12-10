//go:build windows

package whodis

import (
	"golang.org/x/sys/windows"
	"syscall"
	"testing"
	"unsafe"
)

func TestLinkLocalResolverScope(t *testing.T) {
	var raw syscall.RawSockaddrAny
	addr := (*windows.RawSockaddrInet6)(unsafe.Pointer(&raw))
	addr.Family = windows.AF_INET6
	addr.Addr = [16]byte{0xfe, 0x80, 15: 1}
	addr.Scope_id = 9
	socket := windows.SocketAddress{Sockaddr: &raw, SockaddrLength: int32(unsafe.Sizeof(*addr))}
	if got := windowsResolverAddress(&socket, 7); got != "[fe80::1%9]:53" {
		t.Fatal(got)
	}
	addr.Scope_id = 0
	if got := windowsResolverAddress(&socket, 7); got != "[fe80::1%7]:53" {
		t.Fatal(got)
	}
}
