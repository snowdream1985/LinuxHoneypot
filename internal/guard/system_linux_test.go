//go:build linux

package guard

import (
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSystemAddressParsers(t *testing.T) {
	directory := t.TempDir()
	resolv := filepath.Join(directory, "resolv.conf")
	if err := os.WriteFile(resolv, []byte("nameserver 192.0.2.53\nnameserver invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	addresses := resolvConfAddresses(resolv)
	if len(addresses) != 1 || addresses[0] != netip.MustParseAddr("192.0.2.53") {
		t.Fatalf("DNS 解析错误：%v", addresses)
	}

	route4 := filepath.Join(directory, "route")
	content := "Iface Destination Gateway Flags\neth0 00000000 0101A8C0 0003\neth0 0001A8C0 00000000 0001\n"
	if err := os.WriteFile(route4, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	addresses = ipv4DefaultGateways(route4)
	if len(addresses) != 1 || addresses[0] != netip.MustParseAddr("192.168.1.1") {
		t.Fatalf("IPv4 默认网关解析错误：%v", addresses)
	}

	gateway := netip.MustParseAddr("2001:db8::1").As16()
	gatewayHex := hex.EncodeToString(gateway[:])
	route6 := filepath.Join(directory, "route6")
	fields := []string{strings.Repeat("0", 32), "00", strings.Repeat("0", 32), "00", gatewayHex, "00000001", "00000000", "00000000", "00000000", "eth0"}
	if err := os.WriteFile(route6, []byte(strings.Join(fields, " ")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	addresses = ipv6DefaultGateways(route6)
	if len(addresses) != 1 || addresses[0] != netip.MustParseAddr("2001:db8::1") {
		t.Fatalf("IPv6 默认网关解析错误：%v", addresses)
	}
}
