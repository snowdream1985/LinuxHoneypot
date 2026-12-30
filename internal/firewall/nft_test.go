package firewall

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"linuxhoneypot/internal/model"
)

func TestNftSetupCreatesIndependentTable(t *testing.T) {
	var script string
	service := &NftService{run: func(ctx context.Context, arguments []string, input string) (string, error) {
		if strings.Contains(strings.Join(arguments, " "), "list table") {
			return "", errors.New("not found")
		}
		script = input
		return "", nil
	}}
	if err := service.Setup(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"add table inet linuxhoneypot", "hook input", "hook output", "ip saddr @blocked4 drop", "ip6 daddr @blocked6 drop"} {
		if !strings.Contains(script, expected) {
			t.Errorf("初始化脚本缺少 %q", expected)
		}
	}
	if strings.Contains(script, "flush ruleset") {
		t.Fatal("初始化脚本不得清空系统规则")
	}
}

func TestNftBlockAndReconcile(t *testing.T) {
	var calls [][]string
	var input string
	service := &NftService{run: func(ctx context.Context, arguments []string, stdin string) (string, error) {
		calls = append(calls, append([]string(nil), arguments...))
		input = stdin
		return "", nil
	}}
	expires := time.Now().Add(24 * time.Hour)
	if err := service.Block(context.Background(), mustAddr("192.0.2.1"), &expires); err != nil {
		t.Fatal(err)
	}
	if joined := strings.Join(calls[0], " "); !strings.Contains(joined, "blocked4") || !strings.Contains(joined, "192.0.2.1 timeout") {
		t.Fatalf("IPv4 封禁命令错误：%s", joined)
	}
	if err := service.Block(context.Background(), mustAddr("2001:db8::1"), nil); err != nil {
		t.Fatal(err)
	}
	if joined := strings.Join(calls[1], " "); !strings.Contains(joined, "blocked6") || strings.Contains(joined, "timeout") {
		t.Fatalf("IPv6 永久封禁命令错误：%s", joined)
	}

	now := time.Now()
	future := now.Add(time.Hour)
	past := now.Add(-time.Hour)
	records := []model.BlockRecord{
		{Address: "203.0.113.2", ExpiresAt: &future},
		{Address: "203.0.113.3", Simulated: true},
		{Address: "203.0.113.4", ExpiresAt: &past},
	}
	if err := service.Reconcile(context.Background(), records); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(input, "flush set inet linuxhoneypot blocked4") || !strings.Contains(input, "203.0.113.2 timeout") {
		t.Fatalf("恢复脚本错误：%s", input)
	}
	if strings.Contains(input, "203.0.113.3") || strings.Contains(input, "203.0.113.4") {
		t.Fatalf("模拟或过期记录不应恢复：%s", input)
	}
}

func TestNftUnblockIgnoresAlreadyMissingElement(t *testing.T) {
	service := &NftService{run: func(ctx context.Context, arguments []string, input string) (string, error) {
		return "", errors.New("Error: No such file or directory")
	}}
	if err := service.Unblock(context.Background(), mustAddr("203.0.113.1")); err != nil {
		t.Fatalf("已经不存在的规则应视为解封成功：%v", err)
	}
}

func mustAddr(value string) (address netip.Addr) {
	return netip.MustParseAddr(value)
}
