package blocker

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"linuxhoneypot/internal/audit"
	"linuxhoneypot/internal/firewall"
	"linuxhoneypot/internal/guard"
	"linuxhoneypot/internal/model"
	"linuxhoneypot/internal/store"
)

type Blocker struct {
	mu       sync.Mutex
	path     string
	firewall firewall.Service
	guard    *guard.Guard
	logger   *audit.Logger
	records  map[netip.Addr]model.BlockRecord
	dirty    bool
}

func New(dataDirectory string, service firewall.Service, addressGuard *guard.Guard, logger *audit.Logger) (*Blocker, error) {
	blocker := &Blocker{
		path:     filepath.Join(dataDirectory, "blocked.json"),
		firewall: service,
		guard:    addressGuard,
		logger:   logger,
		records:  make(map[netip.Addr]model.BlockRecord),
	}
	if err := blocker.load(); err != nil {
		return nil, err
	}
	return blocker, nil
}

func (b *Blocker) Restore(ctx context.Context, configuration model.Configuration) error {
	if err := b.guard.Update(configuration.ProtectedAddresses); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.removeExpiredLocked(time.Now().UTC()) {
		if err := b.saveLocked(); err != nil {
			return err
		}
	}
	if configuration.SimulateFirewall {
		b.logger.Write("防火墙", "模拟模式", "不会修改真实 nftables 规则；已有真实规则不会被自动删除。", "", 0, 0)
		return nil
	}
	if err := b.firewall.Setup(ctx); err != nil {
		return err
	}
	records := make([]model.BlockRecord, 0, len(b.records))
	for _, record := range b.records {
		if !record.Simulated {
			records = append(records, record)
		}
	}
	if err := b.firewall.Reconcile(ctx, records); err != nil {
		return err
	}
	b.logger.Write("防火墙", "状态已恢复", fmt.Sprintf("nftables 已就绪，恢复 %d 个真实封禁地址。", len(records)), "", 0, 0)
	return nil
}

func (b *Blocker) UpdateProtection(protected []string) error {
	return b.guard.Update(protected)
}

func (b *Blocker) Block(ctx context.Context, address netip.Addr, sourcePort, port int, configuration model.Configuration) error {
	if !configuration.AutoBlock {
		return nil
	}
	address = address.Unmap()
	if reason, protected := b.guard.Check(address); protected {
		b.logger.Write("封禁", "已跳过", "来源地址受保护："+reason, address.String(), sourcePort, port)
		return nil
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now().UTC()
	existing, exists := b.records[address]
	if exists && expired(existing, now) {
		delete(b.records, address)
		exists = false
		b.dirty = true
	}
	if exists {
		updated := existing
		updated.LastSeen = now
		updated.LastPort = port
		updated.HitCount++
		if existing.Simulated && !configuration.SimulateFirewall {
			return b.replaceSimulatedLocked(ctx, address, existing, updated, sourcePort, port, configuration, now)
		}
		b.records[address] = updated
		b.dirty = true
		return nil
	}
	if len(b.records) >= configuration.MaxBlockedAddresses {
		b.logger.Write("封禁", "容量已满", "已达到最大封禁地址数，未添加新地址。", address.String(), sourcePort, port)
		return fmt.Errorf("封禁地址已达到上限 %d", configuration.MaxBlockedAddresses)
	}

	record := newRecord(address, now, port, configuration)
	if !configuration.SimulateFirewall {
		if err := b.firewall.Block(ctx, address, record.ExpiresAt); err != nil {
			b.logger.Write("封禁", "执行失败", err.Error(), address.String(), sourcePort, port)
			return err
		}
	}
	b.records[address] = record
	if err := b.saveLocked(); err != nil {
		delete(b.records, address)
		if !record.Simulated {
			_ = b.firewall.Unblock(context.Background(), address)
		}
		b.logger.Write("封禁", "状态保存失败", err.Error(), address.String(), sourcePort, port)
		return err
	}
	b.logNewBlock(record, sourcePort)
	return nil
}

func (b *Blocker) replaceSimulatedLocked(ctx context.Context, address netip.Addr, old, updated model.BlockRecord, sourcePort, port int, configuration model.Configuration, now time.Time) error {
	replacement := newRecord(address, now, port, configuration)
	replacement.FirstSeen = old.FirstSeen
	replacement.HitCount = updated.HitCount
	if err := b.firewall.Block(ctx, address, replacement.ExpiresAt); err != nil {
		b.records[address] = updated
		b.dirty = true
		b.logger.Write("封禁", "执行失败", err.Error(), address.String(), sourcePort, port)
		return err
	}
	b.records[address] = replacement
	if err := b.saveLocked(); err != nil {
		b.records[address] = old
		_ = b.firewall.Unblock(context.Background(), address)
		return err
	}
	b.logNewBlock(replacement, sourcePort)
	return nil
}

func newRecord(address netip.Addr, now time.Time, port int, configuration model.Configuration) model.BlockRecord {
	record := model.BlockRecord{
		Address:   address.String(),
		FirstSeen: now,
		LastSeen:  now,
		BlockedAt: now,
		LastPort:  port,
		HitCount:  1,
		Simulated: configuration.SimulateFirewall,
	}
	duration, _ := configuration.Duration()
	if duration > 0 {
		expires := now.Add(duration)
		record.ExpiresAt = &expires
	}
	return record
}

func (b *Blocker) logNewBlock(record model.BlockRecord, sourcePort int) {
	mode := "真实"
	message := "已加入 nftables 全局入站/出站拦截"
	if record.Simulated {
		mode = "模拟"
		message = "已模拟全局入站/出站拦截，未修改系统防火墙"
	}
	if record.ExpiresAt != nil {
		message += "，到期时间 " + record.ExpiresAt.Local().Format(time.RFC3339)
	} else {
		message += "，永久有效"
	}
	b.logger.Write("封禁", mode+"封禁", message, record.Address, sourcePort, record.LastPort)
}

func (b *Blocker) Unblock(ctx context.Context, value string, automatic bool) error {
	address, err := netip.ParseAddr(value)
	if err != nil {
		return fmt.Errorf("IP 地址 %q 无效：%w", value, err)
	}
	address = address.Unmap()

	b.mu.Lock()
	defer b.mu.Unlock()
	record, exists := b.records[address]
	if !exists {
		if automatic {
			return nil
		}
		return fmt.Errorf("地址 %s 不在封禁列表中", address)
	}
	if !record.Simulated {
		if err := b.firewall.Unblock(ctx, address); err != nil {
			b.logger.Write("封禁", "解封失败", err.Error(), address.String(), 0, record.LastPort)
			return err
		}
	}
	delete(b.records, address)
	if err := b.saveLocked(); err != nil {
		b.records[address] = record
		if !record.Simulated {
			_ = b.firewall.Block(context.Background(), address, record.ExpiresAt)
		}
		return err
	}
	action := "手动解封"
	if automatic {
		action = "到期解封"
	}
	b.logger.Write("封禁", action, "已删除全局入站/出站拦截。", address.String(), 0, record.LastPort)
	return nil
}

func (b *Blocker) UnblockAll(ctx context.Context) (int, error) {
	records := b.List()
	count := 0
	for _, record := range records {
		if err := b.Unblock(ctx, record.Address, false); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

func (b *Blocker) Expire(ctx context.Context) error {
	now := time.Now().UTC()
	var addresses []string
	b.mu.Lock()
	for address, record := range b.records {
		if expired(record, now) {
			addresses = append(addresses, address.String())
		}
	}
	b.mu.Unlock()
	sort.Strings(addresses)
	for _, address := range addresses {
		if err := b.Unblock(ctx, address, true); err != nil {
			return err
		}
	}
	return nil
}

func (b *Blocker) Flush() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.dirty {
		return nil
	}
	return b.saveLocked()
}

func (b *Blocker) List() []model.BlockRecord {
	b.mu.Lock()
	defer b.mu.Unlock()
	records := make([]model.BlockRecord, 0, len(b.records))
	for _, record := range b.records {
		records = append(records, record)
	}
	sort.Slice(records, func(i, j int) bool { return records[i].Address < records[j].Address })
	return records
}

func (b *Blocker) load() error {
	var state model.BlockedState
	if err := store.ReadJSON(b.path, &state); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("读取封禁状态：%w", err)
	}
	if state.SchemaVersion != model.CurrentSchemaVersion {
		return fmt.Errorf("不支持的封禁状态版本 %d", state.SchemaVersion)
	}
	for _, record := range state.Addresses {
		address, err := netip.ParseAddr(record.Address)
		if err != nil {
			return fmt.Errorf("封禁状态中的地址 %q 无效：%w", record.Address, err)
		}
		address = address.Unmap()
		if record.FirstSeen.IsZero() || record.BlockedAt.IsZero() || record.HitCount == 0 {
			return fmt.Errorf("封禁状态中的地址 %s 缺少必要字段", address)
		}
		record.Address = address.String()
		b.records[address] = record
	}
	return nil
}

func (b *Blocker) saveLocked() error {
	state := model.BlockedState{SchemaVersion: model.CurrentSchemaVersion, Addresses: make([]model.BlockRecord, 0, len(b.records))}
	for _, record := range b.records {
		state.Addresses = append(state.Addresses, record)
	}
	sort.Slice(state.Addresses, func(i, j int) bool { return state.Addresses[i].Address < state.Addresses[j].Address })
	if err := store.WriteJSONAtomic(b.path, state, 0640); err != nil {
		return fmt.Errorf("保存封禁状态：%w", err)
	}
	b.dirty = false
	return nil
}

func (b *Blocker) removeExpiredLocked(now time.Time) bool {
	removed := false
	for address, record := range b.records {
		if expired(record, now) {
			delete(b.records, address)
			removed = true
		}
	}
	return removed
}

func expired(record model.BlockRecord, now time.Time) bool {
	return record.ExpiresAt != nil && !record.ExpiresAt.After(now)
}
