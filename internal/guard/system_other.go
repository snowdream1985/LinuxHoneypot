//go:build !linux

package guard

import "net/netip"

func systemAddresses() []netip.Addr {
	return nil
}
