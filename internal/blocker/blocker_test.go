package blocker

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"linuxhoneypot/internal/audit"
	"linuxhoneypot/internal/firewall"
	"linuxhoneypot/internal/guard"
	"linuxhoneypot/internal/model"
)

type fakeFirewall struct {
	setupCalls int
	blocked    []netip.Addr
	unblocked  []netip.Addr
	reconciled []model.BlockRecord
}

func (f *fakeFirewall) Name() string { return "fake" }
func (f *fakeFirewall) Setup(context.Context) error {
	f.setupCalls++
	return nil
}
func (f *fakeFirewall) Block(_ context.Context, address netip.Addr, _ *time.Time) error {
	f.blocked = append(f.blocked, address)
	return nil
}
func (f *fakeFirewall) Unblock(_ context.Context, address netip.Addr) error {
	f.unblocked = append(f.unblocked, address)
	return nil
}
func (f *fakeFirewall) Reconcile(_ context.Context, records []model.BlockRecord) error {
	f.reconciled = append([]model.BlockRecord(nil), records...)
	return nil
}

var _ firewall.Service = (*fakeFirewall)(nil)

func testConfiguration() model.Configuration {
	configuration := model.DefaultConfiguration()
	configuration.Ports = nil
	configuration.SimulateFirewall = false
	configuration.ProtectedAddresses = []string{"192.0.2.0/24"}
	return configuration
}

func newTestBlocker(t *testing.T) (*Blocker, *fakeFirewall, string) {
	t.Helper()
	directory := t.TempDir()
	logger, err := audit.NewLogger(filepath.Join(directory, "logs"), 0)
	if err != nil {
		t.Fatal(err)
	}
	addressGuard, err := guard.New([]string{"192.0.2.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	service := &fakeFirewall{}
	blockerService, err := New(directory, service, addressGuard, logger)
	if err != nil {
		t.Fatal(err)
	}
	return blockerService, service, directory
}

func TestBlockDeduplicatesPersistsAndUnblocks(t *testing.T) {
	blockerService, service, directory := newTestBlocker(t)
	configuration := testConfiguration()
	address := netip.MustParseAddr("203.0.113.10")
	if err := blockerService.Block(context.Background(), address, 50000, 21, configuration); err != nil {
		t.Fatal(err)
	}
	if err := blockerService.Block(context.Background(), address, 50001, 3306, configuration); err != nil {
		t.Fatal(err)
	}
	if len(service.blocked) != 1 {
		t.Fatalf("重复访问执行了 %d 次真实封禁", len(service.blocked))
	}
	records := blockerService.List()
	if len(records) != 1 || records[0].HitCount != 2 || records[0].LastPort != 3306 || records[0].ExpiresAt == nil {
		t.Fatalf("封禁记录错误：%+v", records)
	}
	if err := blockerService.Flush(); err != nil {
		t.Fatal(err)
	}
	reloaded, err := New(directory, service, blockerService.guard, blockerService.logger)
	if err != nil {
		t.Fatal(err)
	}
	if records := reloaded.List(); len(records) != 1 || records[0].HitCount != 2 {
		t.Fatalf("持久化恢复错误：%+v", records)
	}
	if err := reloaded.Unblock(context.Background(), address.String(), false); err != nil {
		t.Fatal(err)
	}
	if len(service.unblocked) != 1 || len(reloaded.List()) != 0 {
		t.Fatal("手动解封未同时更新防火墙和状态")
	}
}

func TestSimulationUpgradesToRealBlock(t *testing.T) {
	blockerService, service, _ := newTestBlocker(t)
	configuration := testConfiguration()
	configuration.SimulateFirewall = true
	address := netip.MustParseAddr("203.0.113.11")
	if err := blockerService.Block(context.Background(), address, 50000, 8080, configuration); err != nil {
		t.Fatal(err)
	}
	if len(service.blocked) != 0 || !blockerService.List()[0].Simulated {
		t.Fatal("模拟模式不应修改真实防火墙")
	}
	configuration.SimulateFirewall = false
	if err := blockerService.Block(context.Background(), address, 50001, 8080, configuration); err != nil {
		t.Fatal(err)
	}
	if len(service.blocked) != 1 || blockerService.List()[0].Simulated {
		t.Fatal("再次访问时模拟记录未升级为真实封禁")
	}
}

func TestProtectedAddressAndCapacity(t *testing.T) {
	blockerService, service, _ := newTestBlocker(t)
	configuration := testConfiguration()
	if err := blockerService.Block(context.Background(), netip.MustParseAddr("192.0.2.20"), 50000, 21, configuration); err != nil {
		t.Fatal(err)
	}
	if len(blockerService.List()) != 0 || len(service.blocked) != 0 {
		t.Fatal("保护地址不应被封禁")
	}
	configuration.MaxBlockedAddresses = 1
	if err := blockerService.Block(context.Background(), netip.MustParseAddr("203.0.113.12"), 50000, 21, configuration); err != nil {
		t.Fatal(err)
	}
	if err := blockerService.Block(context.Background(), netip.MustParseAddr("203.0.113.13"), 50000, 21, configuration); err == nil {
		t.Fatal("超过容量上限应返回错误")
	}
}

func TestExpireAndRestore(t *testing.T) {
	blockerService, service, _ := newTestBlocker(t)
	configuration := testConfiguration()
	address := netip.MustParseAddr("203.0.113.14")
	if err := blockerService.Block(context.Background(), address, 50000, 21, configuration); err != nil {
		t.Fatal(err)
	}
	blockerService.mu.Lock()
	record := blockerService.records[address]
	past := time.Now().Add(-time.Minute)
	record.ExpiresAt = &past
	blockerService.records[address] = record
	blockerService.mu.Unlock()
	if err := blockerService.Expire(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(service.unblocked) != 1 || len(blockerService.List()) != 0 {
		t.Fatal("到期地址未解封")
	}
	if err := blockerService.Restore(context.Background(), configuration); err != nil {
		t.Fatal(err)
	}
	if service.setupCalls != 1 {
		t.Fatal("真实模式恢复未初始化防火墙")
	}
}
