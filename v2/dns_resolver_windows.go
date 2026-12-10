//go:build windows

package whodis

import (
	"net"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

func systemDNSResolvers() []string {
	var size uint32
	err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, 0, 0, nil, &size)
	if err != windows.ERROR_BUFFER_OVERFLOW || size == 0 {
		return nil
	}
	buffer := make([]byte, size)
	adapters := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buffer[0]))
	if err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, 0, 0, adapters, &size); err != nil {
		return nil
	}
	resolvers := make([]string, 0)
	for adapter := adapters; adapter != nil; adapter = adapter.Next {
		for server := adapter.FirstDnsServerAddress; server != nil; server = server.Next {
			if address := windowsResolverAddress(&server.Address, adapter.Ipv6IfIndex); address != "" {
				resolvers = append(resolvers, address)
			}
		}
	}
	return resolvers
}

func windowsResolverAddress(socket *windows.SocketAddress, adapterIndex uint32) string {
	if address := socket.IP(); address != nil {
		host := address.String()
		if address.To4() == nil && address.IsLinkLocalUnicast() {
			scope := (*windows.RawSockaddrInet6)(unsafe.Pointer(socket.Sockaddr)).Scope_id
			if scope == 0 {
				scope = adapterIndex
			}
			if scope != 0 {
				host += "%" + strconv.FormatUint(uint64(scope), 10)
			}
		}
		return net.JoinHostPort(host, "53")
	}
	return ""
}
