package listener

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"linuxhoneypot/internal/model"
)

type Connection struct {
	PortID     string
	Port       int
	Address    netip.Addr
	SourcePort int
}

type ProbeResult struct {
	Available bool
	Occupied  bool
	Message   string
}

func Probe(address string, port int) ProbeResult {
	endpoint := net.JoinHostPort(address, strconv.Itoa(port))
	probe, err := net.Listen("tcp", endpoint)
	if err == nil {
		_ = probe.Close()
		return ProbeResult{Available: true, Message: "TCP " + endpoint + " 可用"}
	}
	occupied := isAddressInUse(err)
	if occupied {
		message := fmt.Sprintf("TCP %d 已被占用", port)
		if process := processDescription(port); process != "" {
			message += "（" + process + "）"
		}
		return ProbeResult{Occupied: true, Message: message}
	}
	return ProbeResult{Message: fmt.Sprintf("TCP %d 检测失败：%v", port, err)}
}

type Listener struct {
	configuration model.PortConfig
	address       string
	handler       func(Connection)

	mu      sync.RWMutex
	status  model.PortRuntimeInfo
	network net.Listener
	cancel  context.CancelFunc
	done    chan struct{}
}

func New(configuration model.PortConfig, address string, handler func(Connection)) *Listener {
	return &Listener{
		configuration: configuration,
		address:       address,
		handler:       handler,
		status: model.PortRuntimeInfo{
			PortID:  configuration.ID,
			Name:    configuration.Name,
			Port:    configuration.Port,
			State:   "not_started",
			Message: "未启动",
		},
	}
}

func (l *Listener) Start(ctx context.Context) model.PortRuntimeInfo {
	probe := Probe(l.address, l.configuration.Port)
	if !probe.Available {
		state := "error"
		if probe.Occupied {
			state = "occupied"
		}
		l.update(state, probe.Message)
		return l.Snapshot()
	}

	endpoint := net.JoinHostPort(l.address, strconv.Itoa(l.configuration.Port))
	network, err := net.Listen("tcp", endpoint)
	if err != nil {
		state := "error"
		if isAddressInUse(err) {
			state = "occupied"
		}
		l.update(state, "监听启动失败："+err.Error())
		return l.Snapshot()
	}

	listenerContext, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	l.mu.Lock()
	l.network = network
	l.cancel = cancel
	l.done = done
	l.mu.Unlock()
	l.update("listening", "正在监听 TCP "+endpoint)
	go l.acceptLoop(listenerContext, network, done)
	return l.Snapshot()
}

func (l *Listener) acceptLoop(ctx context.Context, network net.Listener, done chan struct{}) {
	defer close(done)
	backoff := 10 * time.Millisecond
	for {
		connection, err := network.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			l.update("error", "接受连接失败，正在重试："+err.Error())
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = 10 * time.Millisecond
		remote, ok := connection.RemoteAddr().(*net.TCPAddr)
		if !ok {
			_ = connection.Close()
			continue
		}
		address, ok := netip.AddrFromSlice(remote.IP)
		_ = connection.Close()
		if !ok {
			continue
		}
		address = address.Unmap()
		now := time.Now().UTC()
		l.mu.Lock()
		l.status.ConnectionCount++
		l.status.LastConnection = &now
		if l.status.State != "listening" {
			l.status.State = "listening"
			l.status.Message = "监听已恢复"
		}
		l.mu.Unlock()
		l.handler(Connection{PortID: l.configuration.ID, Port: l.configuration.Port, Address: address, SourcePort: remote.Port})
	}
}

func (l *Listener) Snapshot() model.PortRuntimeInfo {
	l.mu.RLock()
	defer l.mu.RUnlock()
	status := l.status
	if l.status.LastConnection != nil {
		value := *l.status.LastConnection
		status.LastConnection = &value
	}
	return status
}

func (l *Listener) Stop() {
	l.mu.Lock()
	if l.network == nil {
		l.mu.Unlock()
		return
	}
	network := l.network
	cancel := l.cancel
	done := l.done
	l.network = nil
	l.cancel = nil
	l.done = nil
	l.mu.Unlock()

	cancel()
	_ = network.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
	l.update("stopped", "已停止")
}

func isAddressInUse(err error) bool {
	if errors.Is(err, syscall.EADDRINUSE) {
		return true
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "address already in use") ||
		strings.Contains(message, "only one usage of each socket address")
}

func (l *Listener) update(state, message string) {
	l.mu.Lock()
	l.status.State = state
	l.status.Message = message
	l.mu.Unlock()
}
