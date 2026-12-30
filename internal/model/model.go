package model

import (
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const CurrentSchemaVersion = 1

var portIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

type Configuration struct {
	SchemaVersion       int          `json:"schema_version"`
	ListenAddress       string       `json:"listen_address"`
	AutoBlock           bool         `json:"auto_block"`
	SimulateFirewall    bool         `json:"simulate_firewall"`
	BlockDuration       string       `json:"block_duration"`
	LogRetentionDays    int          `json:"log_retention_days"`
	MaxBlockedAddresses int          `json:"max_blocked_addresses"`
	ProtectedAddresses  []string     `json:"protected_addresses"`
	Ports               []PortConfig `json:"ports"`
}

type PortConfig struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Port        int    `json:"port"`
	Enabled     bool   `json:"enabled"`
	Description string `json:"description"`
}

func DefaultConfiguration() Configuration {
	protected := []string{"127.0.0.0/8", "::1/128"}
	if address, ok := currentSSHPeer(); ok {
		protected = append(protected, address)
	}

	return Configuration{
		SchemaVersion:       CurrentSchemaVersion,
		ListenAddress:       "",
		AutoBlock:           true,
		SimulateFirewall:    true,
		BlockDuration:       "24h",
		LogRetentionDays:    30,
		MaxBlockedAddresses: 10000,
		ProtectedAddresses:  protected,
		Ports: []PortConfig{
			{ID: "ftp", Name: "FTP", Port: 21, Enabled: true, Description: "FTP 连接诱捕"},
			{ID: "mysql", Name: "MySQL", Port: 3306, Enabled: true, Description: "MySQL 连接诱捕"},
			{ID: "rdp", Name: "RDP", Port: 3389, Enabled: true, Description: "RDP 连接诱捕（不模拟远程桌面协议）"},
			{ID: "http-8080", Name: "HTTP", Port: 8080, Enabled: true, Description: "HTTP 备用端口连接诱捕"},
			{ID: "ssh", Name: "SSH", Port: 22, Enabled: false, Description: "SSH 连接诱捕，启用前请确认真实管理服务不会冲突"},
			{ID: "telnet", Name: "Telnet", Port: 23, Enabled: false, Description: "Telnet 连接诱捕"},
			{ID: "redis", Name: "Redis", Port: 6379, Enabled: false, Description: "Redis 连接诱捕"},
		},
	}
}

func currentSSHPeer() (string, bool) {
	for _, variable := range []string{"SSH_CONNECTION", "SSH_CLIENT"} {
		fields := strings.Fields(os.Getenv(variable))
		if len(fields) == 0 {
			continue
		}
		address, err := netip.ParseAddr(fields[0])
		if err == nil {
			return address.Unmap().String(), true
		}
	}
	return "", false
}

func (c Configuration) Copy() Configuration {
	c.ProtectedAddresses = append([]string(nil), c.ProtectedAddresses...)
	c.Ports = append([]PortConfig(nil), c.Ports...)
	return c
}

func (c Configuration) Duration() (time.Duration, error) {
	duration, err := time.ParseDuration(c.BlockDuration)
	if err != nil || duration < 0 {
		return 0, fmt.Errorf("封禁期限 %q 无效，应为 0（永久）或正时长，例如 24h", c.BlockDuration)
	}
	return duration, nil
}

func (c Configuration) Validate() error {
	if c.SchemaVersion != CurrentSchemaVersion {
		return fmt.Errorf("不支持的配置版本 %d", c.SchemaVersion)
	}
	if c.ListenAddress != "" {
		if _, err := netip.ParseAddr(c.ListenAddress); err != nil {
			return fmt.Errorf("监听地址 %q 无效，请使用 IP 地址或留空表示所有网卡", c.ListenAddress)
		}
	}
	if _, err := c.Duration(); err != nil {
		return err
	}
	if c.LogRetentionDays < 1 || c.LogRetentionDays > 3650 {
		return fmt.Errorf("日志保留天数必须在 1-3650 之间")
	}
	if c.MaxBlockedAddresses < 1 || c.MaxBlockedAddresses > 1000000 {
		return fmt.Errorf("最大封禁地址数必须在 1-1000000 之间")
	}
	if len(c.Ports) > 100 {
		return fmt.Errorf("最多允许配置 100 个 TCP 端口")
	}
	if len(c.ProtectedAddresses) > 128 {
		return fmt.Errorf("保护地址最多允许 128 项")
	}

	ids := make(map[string]struct{}, len(c.Ports))
	ports := make(map[int]struct{}, len(c.Ports))
	for _, port := range c.Ports {
		if !portIDPattern.MatchString(port.ID) {
			return fmt.Errorf("端口标识 %q 无效，仅允许字母、数字、点、下划线和连字符", port.ID)
		}
		if _, exists := ids[port.ID]; exists {
			return fmt.Errorf("端口标识 %q 重复", port.ID)
		}
		ids[port.ID] = struct{}{}
		if strings.TrimSpace(port.Name) == "" || utf8.RuneCountInString(port.Name) > 50 {
			return fmt.Errorf("端口 %q 的服务名称不能为空且不能超过 50 个字符", port.ID)
		}
		if utf8.RuneCountInString(port.Description) > 200 {
			return fmt.Errorf("端口 %q 的说明不能超过 200 个字符", port.ID)
		}
		if port.Port < 1 || port.Port > 65535 {
			return fmt.Errorf("端口 %d 无效，有效范围为 1-65535", port.Port)
		}
		if _, exists := ports[port.Port]; exists {
			return fmt.Errorf("TCP 端口 %d 被重复配置", port.Port)
		}
		ports[port.Port] = struct{}{}
	}

	protected := make(map[string]struct{}, len(c.ProtectedAddresses))
	for _, network := range c.ProtectedAddresses {
		prefix, err := ParsePrefix(network)
		if err != nil {
			return fmt.Errorf("保护地址 %q 无效：%w", network, err)
		}
		key := prefix.String()
		if _, exists := protected[key]; exists {
			return fmt.Errorf("保护地址 %q 重复", network)
		}
		protected[key] = struct{}{}
	}
	return nil
}

func ParsePrefix(value string) (netip.Prefix, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return netip.Prefix{}, fmt.Errorf("地址不能为空")
	}
	if !strings.Contains(value, "/") {
		address, err := netip.ParseAddr(value)
		if err != nil {
			return netip.Prefix{}, err
		}
		address = address.Unmap()
		return netip.PrefixFrom(address, address.BitLen()), nil
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return netip.Prefix{}, err
	}
	if prefix.Addr().Is4In6() {
		if prefix.Bits() < 96 {
			return netip.Prefix{}, fmt.Errorf("IPv4 映射前缀 %q 无效", value)
		}
		address := prefix.Addr().Unmap()
		prefix = netip.PrefixFrom(address, prefix.Bits()-96)
	}
	return prefix.Masked(), nil
}

type PortRuntimeInfo struct {
	PortID          string     `json:"port_id"`
	Name            string     `json:"name"`
	Port            int        `json:"port"`
	State           string     `json:"state"`
	Message         string     `json:"message"`
	ConnectionCount uint64     `json:"connection_count"`
	LastConnection  *time.Time `json:"last_connection,omitempty"`
}

type BlockRecord struct {
	Address   string     `json:"address"`
	FirstSeen time.Time  `json:"first_seen"`
	LastSeen  time.Time  `json:"last_seen"`
	BlockedAt time.Time  `json:"blocked_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	LastPort  int        `json:"last_port"`
	HitCount  uint64     `json:"hit_count"`
	Simulated bool       `json:"simulated"`
}

type BlockedState struct {
	SchemaVersion int           `json:"schema_version"`
	Addresses     []BlockRecord `json:"addresses"`
}

type RuntimeStatus struct {
	Running       bool              `json:"running"`
	StartedAt     time.Time         `json:"started_at"`
	Configuration Configuration     `json:"configuration"`
	Ports         []PortRuntimeInfo `json:"ports"`
	BlockedCount  int               `json:"blocked_count"`
}

type LogEntry struct {
	Timestamp     time.Time `json:"timestamp"`
	Category      string    `json:"category"`
	Action        string    `json:"action"`
	Message       string    `json:"message"`
	SourceAddress string    `json:"source_address,omitempty"`
	SourcePort    int       `json:"source_port,omitempty"`
	Port          int       `json:"port,omitempty"`
}
