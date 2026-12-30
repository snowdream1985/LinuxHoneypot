package firewall

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"net/netip"
	"os/exec"
	"sort"
	"strings"
	"time"

	"linuxhoneypot/internal/model"
)

const (
	tableName = "linuxhoneypot"
	set4Name  = "blocked4"
	set6Name  = "blocked6"
)

type NftService struct {
	Path    string
	Timeout time.Duration
	run     func(context.Context, []string, string) (string, error)
}

func NewNftService() *NftService {
	service := &NftService{Timeout: 10 * time.Second}
	service.run = service.runCommand
	return service
}

func (n *NftService) Name() string { return "nftables" }

func (n *NftService) Check(ctx context.Context) (string, error) {
	return n.execute(ctx, []string{"--version"}, "")
}

func (n *NftService) Setup(ctx context.Context) error {
	output, err := n.execute(ctx, []string{"list", "table", "inet", tableName}, "")
	if err == nil {
		for _, required := range []string{"set " + set4Name, "set " + set6Name, "chain input", "chain output"} {
			if !strings.Contains(output, required) {
				return fmt.Errorf("现有 inet %s 表结构不完整，缺少 %s；请检查是否与其他规则冲突", tableName, required)
			}
		}
		return nil
	}

	script := `add table inet linuxhoneypot
add set inet linuxhoneypot blocked4 { type ipv4_addr; flags timeout; }
add set inet linuxhoneypot blocked6 { type ipv6_addr; flags timeout; }
add chain inet linuxhoneypot input { type filter hook input priority -200; policy accept; }
add chain inet linuxhoneypot output { type filter hook output priority -200; policy accept; }
add rule inet linuxhoneypot input ip saddr @blocked4 drop
add rule inet linuxhoneypot input ip6 saddr @blocked6 drop
add rule inet linuxhoneypot output ip daddr @blocked4 drop
add rule inet linuxhoneypot output ip6 daddr @blocked6 drop
`
	if _, createErr := n.execute(ctx, []string{"-f", "-"}, script); createErr != nil {
		return fmt.Errorf("初始化 nftables：%w", createErr)
	}
	return nil
}

func (n *NftService) Block(ctx context.Context, address netip.Addr, expiresAt *time.Time) error {
	address, set, err := normalize(address)
	if err != nil {
		return err
	}
	element := address.String()
	if expiresAt != nil {
		seconds := int64(math.Ceil(time.Until(*expiresAt).Seconds()))
		if seconds < 1 {
			return fmt.Errorf("地址 %s 的封禁已经到期", address)
		}
		element += fmt.Sprintf(" timeout %ds", seconds)
	}
	arguments := []string{"add", "element", "inet", tableName, set, "{ " + element + " }"}
	_, err = n.execute(ctx, arguments, "")
	if err != nil {
		return fmt.Errorf("添加 nftables 封禁元素 %s：%w", address, err)
	}
	return nil
}

func (n *NftService) Unblock(ctx context.Context, address netip.Addr) error {
	address, set, err := normalize(address)
	if err != nil {
		return err
	}
	arguments := []string{"delete", "element", "inet", tableName, set, "{ " + address.String() + " }"}
	_, err = n.execute(ctx, arguments, "")
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "no such file") || strings.Contains(strings.ToLower(err.Error()), "not found") {
			return nil
		}
		return fmt.Errorf("删除 nftables 封禁元素 %s：%w", address, err)
	}
	return nil
}

func (n *NftService) Reconcile(ctx context.Context, records []model.BlockRecord) error {
	ordered := append([]model.BlockRecord(nil), records...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Address < ordered[j].Address })
	var script strings.Builder
	script.WriteString("flush set inet linuxhoneypot blocked4\n")
	script.WriteString("flush set inet linuxhoneypot blocked6\n")
	now := time.Now()
	for _, record := range ordered {
		if record.Simulated {
			continue
		}
		address, set, err := normalizeString(record.Address)
		if err != nil {
			return err
		}
		if record.ExpiresAt != nil && !record.ExpiresAt.After(now) {
			continue
		}
		element := address.String()
		if record.ExpiresAt != nil {
			seconds := int64(math.Ceil(record.ExpiresAt.Sub(now).Seconds()))
			if seconds < 1 {
				continue
			}
			element += fmt.Sprintf(" timeout %ds", seconds)
		}
		fmt.Fprintf(&script, "add element inet linuxhoneypot %s { %s }\n", set, element)
	}
	_, err := n.execute(ctx, []string{"-f", "-"}, script.String())
	if err != nil {
		return fmt.Errorf("恢复 nftables 封禁集合：%w", err)
	}
	return nil
}

func normalizeString(value string) (netip.Addr, string, error) {
	address, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Addr{}, "", fmt.Errorf("封禁地址 %q 无效：%w", value, err)
	}
	return normalize(address)
}

func normalize(address netip.Addr) (netip.Addr, string, error) {
	if !address.IsValid() {
		return netip.Addr{}, "", fmt.Errorf("封禁地址无效")
	}
	address = address.Unmap()
	if address.Zone() != "" {
		address = address.WithZone("")
	}
	if address.Is4() {
		return address, set4Name, nil
	}
	return address, set6Name, nil
}

func (n *NftService) execute(ctx context.Context, arguments []string, input string) (string, error) {
	if n.run != nil {
		return n.run(ctx, arguments, input)
	}
	return n.runCommand(ctx, arguments, input)
}

func (n *NftService) runCommand(ctx context.Context, arguments []string, input string) (string, error) {
	path := n.Path
	if path == "" {
		resolved, err := exec.LookPath("nft")
		if err != nil {
			return "", fmt.Errorf("未找到 nft 命令，请安装 nftables：%w", err)
		}
		path = resolved
	}
	timeout := n.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	commandContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	command := exec.CommandContext(commandContext, path, arguments...)
	command.Stdin = strings.NewReader(input)
	var output bytes.Buffer
	command.Stdout = &output
	command.Stderr = &output
	err := command.Run()
	text := strings.TrimSpace(output.String())
	if len(text) > 2048 {
		text = text[:2048] + "..."
	}
	if commandContext.Err() != nil {
		return text, fmt.Errorf("nft 命令执行超时")
	}
	if err != nil {
		if text != "" {
			return text, fmt.Errorf("nft 命令失败：%w：%s", err, text)
		}
		return text, fmt.Errorf("nft 命令失败：%w", err)
	}
	return text, nil
}
