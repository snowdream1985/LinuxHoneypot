package guard

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os"
	"strings"
)

func systemAddresses() []netip.Addr {
	addresses := make([]netip.Addr, 0)
	addresses = append(addresses, resolvConfAddresses("/etc/resolv.conf")...)
	addresses = append(addresses, ipv4DefaultGateways("/proc/net/route")...)
	addresses = append(addresses, ipv6DefaultGateways("/proc/net/ipv6_route")...)
	return addresses
}

func resolvConfAddresses(path string) []netip.Addr {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	var addresses []netip.Addr
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 2 && fields[0] == "nameserver" {
			if address, err := netip.ParseAddr(fields[1]); err == nil && !address.IsUnspecified() {
				addresses = append(addresses, address)
			}
		}
	}
	return addresses
}

func ipv4DefaultGateways(path string) []netip.Addr {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	var addresses []netip.Addr
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 || fields[1] != "00000000" || len(fields[2]) != 8 {
			continue
		}
		raw, err := hex.DecodeString(fields[2])
		if err != nil {
			continue
		}
		value := binary.LittleEndian.Uint32(raw)
		if value == 0 {
			continue
		}
		var bytes [4]byte
		binary.BigEndian.PutUint32(bytes[:], value)
		addresses = append(addresses, netip.AddrFrom4(bytes))
	}
	return addresses
}

func ipv6DefaultGateways(path string) []netip.Addr {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	var addresses []netip.Addr
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 5 || fields[0] != strings.Repeat("0", 32) || fields[1] != "00" || len(fields[4]) != 32 {
			continue
		}
		raw, err := hex.DecodeString(fields[4])
		if err != nil {
			continue
		}
		var bytes [16]byte
		copy(bytes[:], raw)
		address := netip.AddrFrom16(bytes)
		if !address.IsUnspecified() {
			addresses = append(addresses, address)
		}
	}
	return addresses
}
