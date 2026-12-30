package listener

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"linuxhoneypot/internal/model"
)

func TestListenerCapturesTCPSource(t *testing.T) {
	port := availablePort(t)
	connections := make(chan Connection, 1)
	configuration := model.PortConfig{ID: "test", Name: "测试", Port: port, Enabled: true}
	active := New(configuration, "127.0.0.1", func(connection Connection) { connections <- connection })
	status := active.Start(context.Background())
	if status.State != "listening" {
		t.Fatalf("监听启动失败：%+v", status)
	}
	defer active.Stop()

	connection, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = connection.Close()
	select {
	case captured := <-connections:
		if captured.PortID != "test" || captured.Port != port || !captured.Address.IsLoopback() || captured.SourcePort <= 0 {
			t.Fatalf("捕获信息错误：%+v", captured)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("未捕获 TCP 连接")
	}
	if snapshot := active.Snapshot(); snapshot.ConnectionCount != 1 || snapshot.LastConnection == nil {
		t.Fatalf("监听统计未更新：%+v", snapshot)
	}
	active.Stop()
	if snapshot := active.Snapshot(); snapshot.State != "stopped" {
		t.Fatalf("停止状态错误：%+v", snapshot)
	}
}

func TestOccupiedPort(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	port := occupied.Addr().(*net.TCPAddr).Port
	probe := Probe("127.0.0.1", port)
	if probe.Available || !probe.Occupied {
		t.Fatalf("占用检测结果错误：%+v", probe)
	}
	active := New(model.PortConfig{ID: "occupied", Name: "占用", Port: port}, "127.0.0.1", func(Connection) {})
	if status := active.Start(context.Background()); status.State != "occupied" {
		t.Fatalf("占用端口不应启动：%+v", status)
	}
}

func availablePort(t *testing.T) int {
	t.Helper()
	network, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := network.Addr().(*net.TCPAddr).Port
	if err := network.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}
