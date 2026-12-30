package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"linuxhoneypot/internal/audit"
	"linuxhoneypot/internal/control"
	"linuxhoneypot/internal/firewall"
	"linuxhoneypot/internal/listener"
	"linuxhoneypot/internal/model"
	"linuxhoneypot/internal/store"
)

func initCommand(opts options, stdout io.Writer) error {
	configStore := store.NewConfigStore(opts.dataDirectory)
	created, err := configStore.Init()
	if err != nil {
		return err
	}
	if created {
		fmt.Fprintf(stdout, "已创建默认配置：%s\n默认启用模拟防火墙；启用真实封禁前请配置管理机保护地址。\n", configStore.Path)
	} else {
		fmt.Fprintf(stdout, "配置已存在，未覆盖：%s\n", configStore.Path)
	}
	return nil
}

func checkCommand(opts options, stdout io.Writer) error {
	configStore := store.NewConfigStore(opts.dataDirectory)
	if _, err := configStore.Init(); err != nil {
		return err
	}
	configuration, err := configStore.Load()
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "配置有效：%s\n监听地址：%s\n模拟防火墙：%t\n保护地址：%d 项\n", configStore.Path, displayAddress(configuration.ListenAddress), configuration.SimulateFirewall, len(configuration.ProtectedAddresses))
	if !configuration.SimulateFirewall {
		service := firewall.NewNftService()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		version, err := service.Check(ctx)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "防火墙命令：%s\n", strings.TrimSpace(version))
	}
	failed := false
	for _, port := range configuration.Ports {
		if !port.Enabled {
			continue
		}
		result := listener.Probe(configuration.ListenAddress, port.Port)
		if result.Available {
			fmt.Fprintf(stdout, "[可用] %-20s %s\n", port.Name, result.Message)
		} else {
			failed = true
			fmt.Fprintf(stdout, "[不可用] %-20s %s\n", port.Name, result.Message)
		}
	}
	if failed {
		return fmt.Errorf("部分端口不可用；请调整配置后重新检查（服务运行时自身监听端口也会显示占用）")
	}
	return nil
}

func statusCommand(client *control.Client, stdout io.Writer) error {
	var status model.RuntimeStatus
	if err := client.Get(context.Background(), "/api/status", &status); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "运行状态：%t\n启动时间：%s\n模拟防火墙：%t\n自动封禁：%t\n封禁期限：%s\n封禁地址：%d\n监听地址：%s\n", status.Running, status.StartedAt.Local().Format(time.RFC3339), status.Configuration.SimulateFirewall, status.Configuration.AutoBlock, status.Configuration.BlockDuration, status.BlockedCount, displayAddress(status.Configuration.ListenAddress))
	writer := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(writer, "ID\t名称\tTCP\t状态\t连接数\t说明")
	for _, port := range status.Ports {
		fmt.Fprintf(writer, "%s\t%s\t%d\t%s\t%d\t%s\n", port.PortID, port.Name, port.Port, port.State, port.ConnectionCount, port.Message)
	}
	return writer.Flush()
}

func configCommand(client *control.Client, arguments []string, stdout, stderr io.Writer) error {
	if len(arguments) == 0 {
		return fmt.Errorf("config 需要 show 或 set 子命令")
	}
	switch arguments[0] {
	case "show":
		var configuration model.Configuration
		if err := client.Get(context.Background(), "/api/config", &configuration); err != nil {
			return err
		}
		return printJSON(stdout, configuration)
	case "set":
		var configuration model.Configuration
		if err := client.Get(context.Background(), "/api/config", &configuration); err != nil {
			return err
		}
		original := configuration.Copy()
		flags := newFlagSet("config set", stderr)
		autoBlock := flags.Bool("auto-block", configuration.AutoBlock, "是否自动封禁来源 IP")
		simulate := flags.Bool("simulate", configuration.SimulateFirewall, "是否使用模拟防火墙")
		duration := flags.String("block-duration", configuration.BlockDuration, "封禁期限，例如 24h；0 表示永久")
		listenAddress := flags.String("listen-address", configuration.ListenAddress, "监听 IP，留空表示所有网卡")
		retention := flags.Int("log-retention-days", configuration.LogRetentionDays, "日志保留天数")
		maximum := flags.Int("max-blocked", configuration.MaxBlockedAddresses, "最大封禁地址数")
		confirmReal := flags.Bool("confirm-real-block", false, "确认关闭模拟模式并启用真实全局封禁")
		if err := flags.Parse(arguments[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return fmt.Errorf("config set 不接受位置参数")
		}
		configuration.AutoBlock = *autoBlock
		configuration.SimulateFirewall = *simulate
		configuration.BlockDuration = *duration
		configuration.ListenAddress = strings.TrimSpace(*listenAddress)
		configuration.LogRetentionDays = *retention
		configuration.MaxBlockedAddresses = *maximum
		if original.SimulateFirewall && !configuration.SimulateFirewall && !*confirmReal {
			return fmt.Errorf("关闭模拟模式会启用真实全局封禁；请确认带外恢复和保护地址后追加 --confirm-real-block")
		}
		return updateConfiguration(client, stdout, configuration)
	default:
		return fmt.Errorf("未知 config 子命令 %q", arguments[0])
	}
}

func portsCommand(client *control.Client, arguments []string, stdout, stderr io.Writer) error {
	if len(arguments) == 0 {
		return fmt.Errorf("ports 需要 list、add、enable、disable 或 remove 子命令")
	}
	if arguments[0] == "list" {
		return statusCommand(client, stdout)
	}
	var configuration model.Configuration
	if err := client.Get(context.Background(), "/api/config", &configuration); err != nil {
		return err
	}
	switch arguments[0] {
	case "add":
		flags := newFlagSet("ports add", stderr)
		name := flags.String("name", "", "服务名称（必填）")
		port := flags.Int("port", 0, "TCP 端口（必填）")
		id := flags.String("id", "", "端口标识，留空自动生成")
		description := flags.String("description", "自定义 TCP 连接诱捕", "说明")
		enabled := flags.Bool("enabled", true, "是否立即启用")
		if err := flags.Parse(arguments[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 || strings.TrimSpace(*name) == "" || *port == 0 {
			return fmt.Errorf("ports add 需要 --name 和非零 --port，且不接受多余参数")
		}
		identifier := strings.TrimSpace(*id)
		if identifier == "" {
			generated, err := randomID()
			if err != nil {
				return err
			}
			identifier = "port-" + generated
		}
		configuration.Ports = append(configuration.Ports, model.PortConfig{ID: identifier, Name: strings.TrimSpace(*name), Port: *port, Description: *description, Enabled: *enabled})
	case "enable", "disable":
		if len(arguments) != 2 {
			return fmt.Errorf("ports %s 需要一个端口 ID", arguments[0])
		}
		found := false
		for index := range configuration.Ports {
			if configuration.Ports[index].ID == arguments[1] {
				configuration.Ports[index].Enabled = arguments[0] == "enable"
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("未找到端口 ID %q", arguments[1])
		}
	case "remove":
		if len(arguments) != 2 {
			return fmt.Errorf("ports remove 需要一个端口 ID")
		}
		found := false
		ports := configuration.Ports[:0]
		for _, port := range configuration.Ports {
			if port.ID == arguments[1] {
				found = true
				continue
			}
			ports = append(ports, port)
		}
		if !found {
			return fmt.Errorf("未找到端口 ID %q", arguments[1])
		}
		configuration.Ports = ports
	default:
		return fmt.Errorf("未知 ports 子命令 %q", arguments[0])
	}
	return updateConfiguration(client, stdout, configuration)
}

func allowlistCommand(client *control.Client, arguments []string, stdout, stderr io.Writer) error {
	if len(arguments) == 0 {
		return fmt.Errorf("allowlist 需要 list、add 或 remove 子命令")
	}
	var configuration model.Configuration
	if err := client.Get(context.Background(), "/api/config", &configuration); err != nil {
		return err
	}
	switch arguments[0] {
	case "list":
		for _, address := range configuration.ProtectedAddresses {
			fmt.Fprintln(stdout, address)
		}
		return nil
	case "add", "remove":
		if len(arguments) != 2 {
			return fmt.Errorf("allowlist %s 需要一个 IP 或 CIDR", arguments[0])
		}
		prefix, err := model.ParsePrefix(arguments[1])
		if err != nil {
			return err
		}
		if arguments[0] == "add" {
			for _, existing := range configuration.ProtectedAddresses {
				current, _ := model.ParsePrefix(existing)
				if current == prefix {
					return fmt.Errorf("保护地址 %s 已存在", prefix)
				}
			}
			configuration.ProtectedAddresses = append(configuration.ProtectedAddresses, prefix.String())
		} else {
			found := false
			addresses := configuration.ProtectedAddresses[:0]
			for _, existing := range configuration.ProtectedAddresses {
				current, _ := model.ParsePrefix(existing)
				if current == prefix {
					found = true
					continue
				}
				addresses = append(addresses, existing)
			}
			if !found {
				return fmt.Errorf("保护地址 %s 不存在", prefix)
			}
			configuration.ProtectedAddresses = addresses
		}
		return updateConfiguration(client, stdout, configuration)
	default:
		return fmt.Errorf("未知 allowlist 子命令 %q", arguments[0])
	}
}

func blockedCommand(client *control.Client, arguments []string, stdout, stderr io.Writer) error {
	if len(arguments) != 1 || arguments[0] != "list" {
		return fmt.Errorf("请使用 blocked list")
	}
	var records []model.BlockRecord
	if err := client.Get(context.Background(), "/api/blocked", &records); err != nil {
		return err
	}
	writer := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(writer, "来源 IP\t最后端口\t命中次数\t模式\t到期时间")
	for _, record := range records {
		mode := "真实"
		if record.Simulated {
			mode = "模拟"
		}
		expires := "永久"
		if record.ExpiresAt != nil {
			expires = record.ExpiresAt.Local().Format(time.RFC3339)
		}
		fmt.Fprintf(writer, "%s\t%d\t%d\t%s\t%s\n", record.Address, record.LastPort, record.HitCount, mode, expires)
	}
	return writer.Flush()
}

func unblockCommand(client *control.Client, arguments []string, stdout, stderr io.Writer) error {
	flags := newFlagSet("unblock", stderr)
	all := flags.Bool("all", false, "解除全部封禁")
	confirmed := flags.Bool("yes", false, "确认全部解封")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	input := map[string]any{}
	if *all {
		if flags.NArg() != 0 || !*confirmed {
			return fmt.Errorf("全部解封需要 --all --yes，且不能同时提供 IP")
		}
		input["all"] = true
	} else {
		if flags.NArg() != 1 {
			return fmt.Errorf("请提供一个待解封 IP，或使用 --all --yes")
		}
		address, err := netip.ParseAddr(flags.Arg(0))
		if err != nil {
			return fmt.Errorf("IP 地址无效：%w", err)
		}
		input["address"] = address.Unmap().String()
	}
	var response map[string]any
	if err := client.Post(context.Background(), "/api/unblock", input, &response); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%v", response["message"])
	if count, exists := response["count"]; exists {
		fmt.Fprintf(stdout, "：%.0f 个地址", count)
	}
	fmt.Fprintln(stdout)
	return nil
}

func logsCommand(opts options, arguments []string, stdout, stderr io.Writer) error {
	flags := newFlagSet("logs", stderr)
	limit := flags.Int("limit", 100, "最多返回多少条（1-10000）")
	ip := flags.String("ip", "", "按来源 IP 精确筛选")
	port := flags.Int("port", 0, "按目标端口筛选")
	category := flags.String("category", "", "按分类筛选：访问、封禁、配置、监听、系统、防火墙、日志")
	sinceValue := flags.String("since", "", "起始时间，支持 RFC3339 或相对时长如 24h")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if flags.NArg() != 0 || *limit < 1 || *limit > 10000 {
		return fmt.Errorf("logs 不接受位置参数，--limit 必须在 1-10000 之间")
	}
	filter := audit.Filter{Limit: *limit, IP: *ip, Category: *category}
	if *port != 0 {
		if *port < 1 || *port > 65535 {
			return fmt.Errorf("筛选端口无效")
		}
		filter.Port = port
	}
	if *sinceValue != "" {
		since, err := parseSince(*sinceValue)
		if err != nil {
			return err
		}
		filter.Since = &since
	}
	logger, err := audit.NewLogger(filepath.Join(opts.dataDirectory, "logs"), 0)
	if err != nil {
		return err
	}
	entries, err := logger.ReadRecent(filter)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		source := entry.SourceAddress
		if source != "" && entry.SourcePort > 0 {
			source = net.JoinHostPort(source, fmt.Sprintf("%d", entry.SourcePort))
		}
		if source == "" {
			source = "-"
		}
		target := "-"
		if entry.Port > 0 {
			target = fmt.Sprintf("%d", entry.Port)
		}
		fmt.Fprintf(stdout, "%s [%s/%s] %s -> %s %s\n", entry.Timestamp.Local().Format(time.RFC3339), entry.Category, entry.Action, source, target, entry.Message)
	}
	return nil
}

func updateConfiguration(client *control.Client, stdout io.Writer, configuration model.Configuration) error {
	var updated model.Configuration
	if err := client.Put(context.Background(), "/api/config", configuration, &updated); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "配置已保存并应用。")
	return nil
}

func printJSON(writer io.Writer, value any) error {
	encoder := json.NewEncoder(writer)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	return flags
}

func randomID() (string, error) {
	bytes := make([]byte, 6)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes), nil
}

func parseSince(value string) (time.Time, error) {
	if duration, err := time.ParseDuration(value); err == nil {
		if duration <= 0 {
			return time.Time{}, fmt.Errorf("相对起始时间必须为正时长")
		}
		return time.Now().Add(-duration), nil
	}
	stamp, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("--since 应为 RFC3339 时间或 24h 等相对时长")
	}
	return stamp, nil
}

func displayAddress(address string) string {
	if address == "" {
		return "所有网卡（IPv4/IPv6）"
	}
	return address
}
