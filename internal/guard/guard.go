package guard

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
)

type Guard struct {
	mu        sync.RWMutex
	extra     []netip.Prefix
	automatic map[netip.Addr]string
}

func New(protected []string) (*Guard, error) {
	guard := &Guard{automatic: make(map[netip.Addr]string)}
	local, err := net.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("读取本机网卡地址：%w", err)
	}
	for _, network := range local {
		var address netip.Addr
		switch value := network.(type) {
		case *net.IPNet:
			address, _ = netip.ParseAddr(value.IP.String())
		case *net.IPAddr:
			address, _ = netip.ParseAddr(value.IP.String())
		default:
			address, _ = netip.ParseAddr(strings.Split(network.String(), "/")[0])
		}
		if address.IsValid() {
			guard.automatic[address.Unmap()] = "本机网卡地址"
		}
	}
	for _, address := range systemAddresses() {
		guard.automatic[address.Unmap()] = "默认网关或 DNS 地址"
	}
	for _, variable := range []string{"SSH_CONNECTION", "SSH_CLIENT"} {
		fields := strings.Fields(os.Getenv(variable))
		if len(fields) > 0 {
			if address, err := netip.ParseAddr(fields[0]); err == nil {
				guard.automatic[address.Unmap()] = "当前 SSH 管理来源"
			}
		}
	}
	if err := guard.Update(protected); err != nil {
		return nil, err
	}
	return guard, nil
}

func (g *Guard) Update(protected []string) error {
	prefixes := make([]netip.Prefix, 0, len(protected))
	for _, value := range protected {
		prefix, err := parsePrefix(value)
		if err != nil {
			return err
		}
		prefixes = append(prefixes, prefix)
	}
	g.mu.Lock()
	g.extra = prefixes
	g.mu.Unlock()
	return nil
}

func (g *Guard) Check(address netip.Addr) (string, bool) {
	if !address.IsValid() {
		return "无效地址", true
	}
	address = address.Unmap()
	if address.Zone() != "" {
		address = address.WithZone("")
	}
	if address.IsUnspecified() {
		return "未指定地址", true
	}
	if address.IsLoopback() {
		return "回环地址", true
	}
	if address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() {
		return "链路本地地址", true
	}
	if address.IsMulticast() {
		return "组播地址", true
	}

	g.mu.RLock()
	defer g.mu.RUnlock()
	if reason, exists := g.automatic[address]; exists {
		return reason, true
	}
	for _, prefix := range g.extra {
		if prefix.Contains(address) {
			return "用户保护范围 " + prefix.String(), true
		}
	}
	return "", false
}

func parsePrefix(value string) (netip.Prefix, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return netip.Prefix{}, fmt.Errorf("保护地址不能为空")
	}
	if !strings.Contains(value, "/") {
		address, err := netip.ParseAddr(value)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("保护地址 %q 无效：%w", value, err)
		}
		address = address.Unmap()
		return netip.PrefixFrom(address, address.BitLen()), nil
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("保护地址 %q 无效：%w", value, err)
	}
	if prefix.Addr().Is4In6() {
		if prefix.Bits() < 96 {
			return netip.Prefix{}, fmt.Errorf("保护地址 %q 的 IPv4 映射前缀无效", value)
		}
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
	}
	return prefix.Masked(), nil
}
