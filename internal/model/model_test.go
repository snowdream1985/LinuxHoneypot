package model

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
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
	expected := []int{21, 23, 25, 53, 110, 135, 139, 143, 389, 445, 465, 636, 993, 995, 1433, 1521, 2049, 2181, 2375, 3306, 3389, 5432, 5672, 5900, 6379, 6443, 8080, 9200, 11211, 15672, 27017}
	ports := make(map[int]bool)
	for _, port := range configuration.Ports {
		if !port.Enabled {
			t.Errorf("默认端口 %d 未启用", port.Port)
		}
		ports[port.Port] = true
	}
	for _, port := range expected {
		if !ports[port] {
			t.Errorf("默认配置缺少端口 %d", port)
		}
	}
	for _, port := range []int{22, 80, 443} {
		if ports[port] {
			t.Errorf("默认配置不应包含端口 %d", port)
		}
	}
	if len(ports) != len(expected) || len(configuration.Ports) != len(expected) {
		t.Fatalf("默认端口数量 = %d，应为 %d", len(ports), len(expected))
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

func TestExampleConfigMatchesDefaultPorts(t *testing.T) {
	encoded, err := os.ReadFile(filepath.Join("..", "..", "packaging", "config.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	var example Configuration
	if err := json.Unmarshal(encoded, &example); err != nil {
		t.Fatal(err)
	}
	if err := example.Validate(); err != nil {
		t.Fatalf("示例配置无效：%v", err)
	}
	if !reflect.DeepEqual(DefaultConfiguration().Ports, example.Ports) {
		t.Fatal("packaging/config.example.json 的端口列表与软件默认配置不一致")
	}
}
