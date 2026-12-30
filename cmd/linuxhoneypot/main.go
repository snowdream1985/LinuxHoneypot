package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"

	"linuxhoneypot/internal/control"
	"linuxhoneypot/internal/engine"
)

const version = "0.1.0"

type options struct {
	dataDirectory string
	socketPath    string
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "错误："+err.Error())
		os.Exit(1)
	}
}

func run(arguments []string, stdout, stderr io.Writer) error {
	defaultData := os.Getenv("LINUXHONEYPOT_DATA_DIR")
	if defaultData == "" {
		if runtime.GOOS == "linux" {
			defaultData = "/var/lib/linuxhoneypot"
		} else {
			defaultData = "./data"
		}
	}
	defaultSocket := os.Getenv("LINUXHONEYPOT_SOCKET")
	if defaultSocket == "" {
		if runtime.GOOS == "linux" {
			defaultSocket = "/run/linuxhoneypot/control.sock"
		} else {
			defaultSocket = filepath.Join(defaultData, "control.sock")
		}
	}

	global := flag.NewFlagSet("linuxhoneypot", flag.ContinueOnError)
	global.SetOutput(stderr)
	dataDirectory := global.String("data-dir", defaultData, "配置、状态和日志目录")
	socketPath := global.String("socket", defaultSocket, "本地管理 Unix socket 路径")
	global.Usage = func() { usage(stderr) }
	if err := global.Parse(arguments); err != nil {
		return err
	}
	args := global.Args()
	if len(args) == 0 {
		usage(stdout)
		return nil
	}
	opts := options{dataDirectory: *dataDirectory, socketPath: *socketPath}
	command, commandArgs := args[0], args[1:]
	client := control.NewClient(opts.socketPath)
	defer client.Close()

	switch command {
	case "help", "--help", "-h":
		usage(stdout)
		return nil
	case "version":
		fmt.Fprintf(stdout, "linuxhoneypot %s\n", version)
		return nil
	case "init":
		return initCommand(opts, stdout)
	case "run":
		return runCommand(opts, stdout)
	case "check":
		return checkCommand(opts, stdout)
	case "status":
		return statusCommand(client, stdout)
	case "config":
		return configCommand(client, commandArgs, stdout, stderr)
	case "ports":
		return portsCommand(client, commandArgs, stdout, stderr)
	case "allowlist":
		return allowlistCommand(client, commandArgs, stdout, stderr)
	case "blocked":
		return blockedCommand(client, commandArgs, stdout, stderr)
	case "unblock":
		return unblockCommand(client, commandArgs, stdout, stderr)
	case "logs":
		return logsCommand(opts, commandArgs, stdout, stderr)
	case "reload":
		var response map[string]string
		if err := client.Post(context.Background(), "/api/reload", map[string]string{}, &response); err != nil {
			return err
		}
		fmt.Fprintln(stdout, response["message"])
		return nil
	default:
		return fmt.Errorf("未知命令 %q，请使用 help 查看帮助", command)
	}
}

func runCommand(opts options, stdout io.Writer) error {
	if len(opts.dataDirectory) == 0 {
		return fmt.Errorf("数据目录不能为空")
	}
	service, err := engine.New(opts.dataDirectory)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	server := control.NewServer(opts.socketPath, service)
	network, err := server.Listen()
	if err != nil {
		return err
	}
	defer func() {
		_ = network.Close()
		_ = os.Remove(opts.socketPath)
	}()
	if err := service.Start(ctx); err != nil {
		return err
	}
	defer service.Stop()
	fmt.Fprintf(stdout, "Linux Honeypot 已启动，数据目录：%s，管理 socket：%s\n", opts.dataDirectory, opts.socketPath)
	if err := server.Serve(ctx, network); err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}

func usage(writer io.Writer) {
	fmt.Fprint(writer, `Linux Honeypot - Linux TCP 连接级蜜罐

用法：
  linuxhoneypot [--data-dir 路径] [--socket 路径] <命令> [参数]

服务与检查：
  init                     创建默认配置（不会覆盖已有配置）
  run                      前台运行后台服务，供 systemd 调用
  check                    校验配置、检查启用端口和 nft 命令
  status                   查看监听状态与封禁数量
  reload                   重新加载手工修改后的配置文件

配置管理（需要后台服务运行）：
  config show              查看当前配置
  config set [选项]         修改封禁策略和运行参数
  ports list               列出端口及运行状态
  ports add [选项]          添加自定义 TCP 端口
  ports enable <ID>        启用端口
  ports disable <ID>       停用端口
  ports remove <ID>        删除端口
  allowlist list           查看用户保护地址
  allowlist add <IP/CIDR>  添加保护地址
  allowlist remove <值>    删除保护地址

封禁与日志：
  blocked list             查看封禁地址
  unblock <IP>             手动解封
  unblock --all --yes      解除全部封禁
  logs [选项]               查询审计日志
  version                  查看版本

使用 <命令> -h 查看子命令选项。全局选项必须放在命令之前。
首次配置默认启用模拟防火墙，不会修改真实 nftables 规则。
`)
}
