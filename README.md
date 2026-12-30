# Linux Honeypot

面向 Debian/Ubuntu 等 systemd Linux 主机的 TCP 连接级蜜罐。监听管理员配置的端口，记录来源 IP，并可通过独立 nftables 表对该 IP 执行全协议、全端口、入站和出站封禁。

## 功能与边界

- 默认启用 31 个常见 TCP 端口，与 WindowsHoneypot 的端口列表对齐，包括 FTP `21`、Telnet `23`、MySQL `3306`、RDP `3389`、HTTP `8080`、MongoDB `27017` 等；不包含 SSH `22`、HTTP `80`、HTTPS `443`。所有默认端口均可独立停用，另支持最多 100 个自定义 TCP 端口。
- 监听前检测端口占用，绑定时再次处理竞争；单个端口失败不影响其他端口。Linux 上通过 `ss` 尽可能显示进程名和 PID。
- 接受 TCP 连接后记录来源 IP、来源端口、目标端口和时间，立即关闭连接，再执行去重封禁。
- 默认临时封禁 24 小时，支持永久封禁、手动解封、全部解封、到期自动解封和重启恢复。
- 首次配置启用**模拟防火墙**，完整执行监听、日志和状态流程但不修改真实防火墙。
- 使用 `inet linuxhoneypot` 独立 nftables 表及 `blocked4`/`blocked6` 动态集合，不清空现有规则。停止服务也不会自动删除已有规则。
- 配置、封禁状态原子持久化；访问、封禁、解封、端口变更、监听状态和异常写入每日 JSON Lines 审计日志。
- 管理接口只监听权限为 `0600` 的本地 Unix socket，不开放额外 TCP 管理端口。
- 当前是连接级传感器：不模拟 FTP/MySQL/RDP/HTTP 协议，不采集账号、密码或请求载荷，也不支持 UDP。

## 构建

需要 Go 1.22 或更高版本，无第三方 Go 依赖。

```bash
go test ./...
go build -trimpath -o dist/linuxhoneypot ./cmd/linuxhoneypot
```

在 Windows 上构建 Linux AMD64 可执行文件：

```powershell
$env:GOOS = "linux"
$env:GOARCH = "amd64"
go build -trimpath -o dist/linuxhoneypot ./cmd/linuxhoneypot
```

单元测试使用伪防火墙，不会执行 `nft` 或修改系统设置。真实 nftables、systemd 权限和封禁效果仍须在隔离 Linux 虚拟机中验收。

## 首次部署

建议在专用、可重建的隔离虚拟机中部署，不与真实 SSH、数据库或 Web 服务混部。准备云平台串口、带外控制台或其他恢复方式。

```bash
sudo apt-get install nftables iproute2
sudo useradd --system --home /var/lib/linuxhoneypot --shell /usr/sbin/nologin linuxhoneypot
sudo install -d -m 0750 -o linuxhoneypot -g linuxhoneypot /var/lib/linuxhoneypot
sudo install -m 0755 dist/linuxhoneypot /usr/local/bin/linuxhoneypot
sudo install -d -m 0755 /usr/local/share/doc/linuxhoneypot
sudo install -m 0644 README.md /usr/local/share/doc/linuxhoneypot/README.md
sudo -u linuxhoneypot /usr/local/bin/linuxhoneypot init
sudo install -m 0644 packaging/linuxhoneypot.service /etc/systemd/system/linuxhoneypot.service
sudo systemctl daemon-reload
sudo systemctl enable --now linuxhoneypot
sudo linuxhoneypot status
```

systemd 服务以独立用户运行，仅保留 `CAP_NET_BIND_SERVICE` 和 `CAP_NET_ADMIN`。配置和状态默认位于 `/var/lib/linuxhoneypot`，管理 socket 位于 `/run/linuxhoneypot/control.sock`。

启动前也可单独检查配置和端口；注意在服务已经运行时执行检查，服务自己的监听端口会显示为占用：

```bash
sudo linuxhoneypot check
```

## 先验证模拟模式

1. 将实际管理机 IP 或管理网段加入保护列表。以下地址仅为文档示例，必须替换：

   ```bash
   sudo linuxhoneypot allowlist add 203.0.113.10/32
   ```

2. 从另一台测试机连接一个启用且未占用的端口，例如：

   ```bash
   nc -vz 蜜罐主机IP 8080
   ```

3. 检查访问日志、模拟封禁记录和端口状态：

   ```bash
   sudo linuxhoneypot status
   sudo linuxhoneypot blocked list
   sudo linuxhoneypot logs --limit 50
   sudo linuxhoneypot unblock 测试机IP
   ```

## 启用真实封禁

真实模式会把符合策略的来源 IP 加入 nftables，拦截其所有协议和端口的入站、出站流量。NAT 出口后的合法用户可能共享同一 IP，扫描还可能快速增加封禁地址和日志数量。

启用前必须确认：

- 管理机、备用运维出口、默认网关、DNS 和其他关键基础设施已正确保护。
- 已有带外恢复方式，不会仅依赖被测试的 SSH 连接。
- 已用模拟模式验证端口、日志、解封和配置流程。

随后显式执行：

```bash
sudo linuxhoneypot config set --simulate=false --confirm-real-block
```

系统始终自动保护回环、本机网卡、链路本地、组播、默认网关、DNS 和可识别的当前 SSH 来源；用户保护列表是额外保护，不应只依赖自动识别。

常用策略修改：

```bash
# 修改临时封禁期限
sudo linuxhoneypot config set --block-duration=12h

# 永久封禁（不建议在不可信大规模扫描环境中使用）
sudo linuxhoneypot config set --block-duration=0

# 暂停新的自动封禁，已有规则继续有效
sudo linuxhoneypot config set --auto-block=false

# 回到模拟模式；已有真实规则不会被自动清除
sudo linuxhoneypot config set --simulate=true
```

## 端口和保护地址管理

以下操作需要后台服务运行，保存后立即应用并记录配置日志：

```bash
sudo linuxhoneypot ports list
sudo linuxhoneypot ports add --name "HTTP Alt" --port 8000 --description "备用 HTTP 诱捕" --enabled=true
sudo linuxhoneypot ports disable port-标识
sudo linuxhoneypot ports enable port-标识
sudo linuxhoneypot ports remove port-标识

sudo linuxhoneypot allowlist list
sudo linuxhoneypot allowlist add 198.51.100.0/24
sudo linuxhoneypot allowlist remove 198.51.100.0/24
```

也可手工编辑 `/var/lib/linuxhoneypot/config.json`，再执行 `sudo linuxhoneypot reload` 或 `sudo systemctl reload linuxhoneypot`。无效配置会被拒绝，但手工编辑前仍建议备份。

主要配置项：

- `listen_address`：监听 IP；空字符串表示所有可用网卡，并尽可能同时支持 IPv4/IPv6。
- `auto_block`：是否自动封禁；关闭不会删除已有封禁。
- `simulate_firewall`：是否仅记录模拟封禁。
- `block_duration`：Go 时长格式，如 `30m`、`24h`；`0` 表示永久。
- `log_retention_days`：日志保留天数。
- `max_blocked_addresses`：封禁状态容量上限，默认 10000。
- `protected_addresses`：额外保护的 IP/CIDR。
- `ports`：TCP 端口配置。

## 日志与封禁管理

```bash
sudo linuxhoneypot logs --limit 100
sudo linuxhoneypot logs --ip 203.0.113.20 --port 8080 --since 24h
sudo linuxhoneypot logs --category 配置 --since 2026-12-30T00:00:00Z

sudo linuxhoneypot blocked list
sudo linuxhoneypot unblock 203.0.113.20
sudo linuxhoneypot unblock --all --yes
```

日志位于 `/var/lib/linuxhoneypot/logs/audit-YYYY-MM-DD.jsonl`，时间戳使用 UTC。同一来源的高频访问日志会限速，封禁记录中的 `hit_count` 仍会累计。配置和封禁文件权限为 `0640`，目录为 `0750`。

## 故障恢复

正常解封优先使用 `unblock`。如果真实规则导致管理中断，从带外控制台执行：

```bash
sudo systemctl stop linuxhoneypot
sudo nft delete table inet linuxhoneypot
```

这只会删除本程序的独立表，不会清空其他防火墙规则。封禁状态文件仍存在，真实模式下重启会恢复规则；如需避免恢复，可在停止服务后备份并移走状态文件：

```bash
sudo mv /var/lib/linuxhoneypot/blocked.json /var/lib/linuxhoneypot/blocked.recovery-backup.json
```

服务异常排查：

```bash
systemctl status linuxhoneypot
journalctl -u linuxhoneypot -n 100 --no-pager
sudo linuxhoneypot logs --category 系统 --limit 100
```

## 安全说明

- 只暴露在隔离环境中可承受的诱捕端口；云安全组和边界防火墙仍需限制真实管理面。
- 自动保护与用户白名单无法识别所有业务依赖。对关键服务地址、监控、备份和集群节点应显式配置保护。
- IPv6 默认按单个 `/128` 地址封禁，不自动封禁整个 `/64`。
- 本程序只管理自己的 nftables 表，但不能保证第三方安全软件不会修改或绕过规则；生产使用前应验证与 firewalld、UFW 等现有组件的实际规则顺序。
- 不要将管理 socket 改为 TCP 或暴露到不可信网络。IP 日志应按组织合规要求设置保留周期。
