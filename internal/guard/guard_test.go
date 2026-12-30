package guard

import (
	"net/netip"
	"testing"
)

func TestGuardProtectsAutomaticAndConfiguredAddresses(t *testing.T) {
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_CLIENT", "")
	addressGuard, err := New([]string{"192.0.2.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"127.0.0.1", "::1", "169.254.1.1", "224.0.0.1", "192.0.2.8"} {
		if reason, protected := addressGuard.Check(netip.MustParseAddr(value)); !protected {
			t.Errorf("地址 %s 应受保护", value)
		} else if reason == "" {
			t.Errorf("地址 %s 缺少保护原因", value)
		}
	}
	if _, protected := addressGuard.Check(netip.MustParseAddr("::ffff:192.0.2.8")); !protected {
		t.Fatal("IPv4 映射地址应命中 IPv4 保护范围")
	}
	if _, protected := addressGuard.Check(netip.MustParseAddr("203.0.113.88")); protected {
		t.Fatal("普通外部地址不应被误判为保护地址")
	}
}
