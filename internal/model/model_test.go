package model

import (
	"testing"
	"time"
)

func TestDefaultConfiguration(t *testing.T) {
	configuration := DefaultConfiguration()
	if err := configuration.Validate(); err != nil {
		t.Fatalf("默认配置无效：%v", err)
	}
	if !configuration.SimulateFirewall || !configuration.AutoBlock {
		t.Fatal("默认应启用自动封禁和模拟防火墙")
	}
	duration, err := configuration.Duration()
	if err != nil || duration != 24*time.Hour {
		t.Fatalf("默认封禁期限 = %v, %v", duration, err)
	}
	enabled := make(map[int]bool)
	for _, port := range configuration.Ports {
		if port.Enabled {
			enabled[port.Port] = true
		}
	}
	for _, port := range []int{21, 3306, 3389, 8080} {
		if !enabled[port] {
			t.Errorf("默认端口 %d 未启用", port)
		}
	}
	if len(enabled) != 4 {
		t.Fatalf("默认启用端口数量 = %d，应为 4", len(enabled))
	}
}

func TestConfigurationValidation(t *testing.T) {
	configuration := DefaultConfiguration()
	configuration.Ports = append(configuration.Ports, PortConfig{ID: "duplicate", Name: "重复", Port: 21})
	if err := configuration.Validate(); err == nil {
		t.Fatal("重复端口应被拒绝")
	}
	configuration = DefaultConfiguration()
	configuration.BlockDuration = "forever"
	if err := configuration.Validate(); err == nil {
		t.Fatal("无效封禁期限应被拒绝")
	}
	configuration = DefaultConfiguration()
	configuration.ListenAddress = "all interfaces"
	if err := configuration.Validate(); err == nil {
		t.Fatal("无效监听地址应被拒绝")
	}
}

func TestParsePrefix(t *testing.T) {
	prefix, err := ParsePrefix("192.0.2.8")
	if err != nil || prefix.String() != "192.0.2.8/32" {
		t.Fatalf("单地址前缀 = %v, %v", prefix, err)
	}
	prefix, err = ParsePrefix("192.0.2.8/24")
	if err != nil || prefix.String() != "192.0.2.0/24" {
		t.Fatalf("CIDR 未规范化：%v, %v", prefix, err)
	}
	if _, err := ParsePrefix("::ffff:192.0.2.1/80"); err == nil {
		t.Fatal("过短的 IPv4 映射前缀应被拒绝")
	}
}
