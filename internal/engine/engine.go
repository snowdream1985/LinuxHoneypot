package engine

import (
	"context"
	"fmt"
	"net/netip"
	"reflect"
	"sort"
	"sync"
	"time"

	"linuxhoneypot/internal/audit"
	"linuxhoneypot/internal/blocker"
	"linuxhoneypot/internal/firewall"
	"linuxhoneypot/internal/guard"
	"linuxhoneypot/internal/listener"
	"linuxhoneypot/internal/model"
	"linuxhoneypot/internal/store"
)

type Engine struct {
	mu          sync.RWMutex
	dataDir     string
	configStore store.ConfigStore
	logger      *audit.Logger
	guard       *guard.Guard
	blocker     *blocker.Blocker
	config      model.Configuration
	listeners   map[string]*listener.Listener
	running     bool
	startedAt   time.Time
	ctx         context.Context
	cancel      context.CancelFunc
	slots       chan struct{}
	handlers    sync.WaitGroup
	rate        *eventRateLimiter
}

func New(dataDirectory string) (*Engine, error) {
	configStore := store.NewConfigStore(dataDirectory)
	if _, err := configStore.Init(); err != nil {
		return nil, err
	}
	configuration, err := configStore.Load()
	if err != nil {
		return nil, err
	}
	logger, err := audit.NewLogger(dataDirectory+"/logs", configuration.LogRetentionDays)
	if err != nil {
		return nil, err
	}
	addressGuard, err := guard.New(configuration.ProtectedAddresses)
	if err != nil {
		return nil, err
	}
	blockerService, err := blocker.New(dataDirectory, firewall.NewNftService(), addressGuard, logger)
	if err != nil {
		return nil, err
	}
	return &Engine{
		dataDir:     dataDirectory,
		configStore: configStore,
		logger:      logger,
		guard:       addressGuard,
		blocker:     blockerService,
		config:      configuration,
		listeners:   make(map[string]*listener.Listener),
		slots:       make(chan struct{}, 64),
		rate:        newEventRateLimiter(),
	}, nil
}

func (e *Engine) Start(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.running {
		return fmt.Errorf("蜜罐服务已经启动")
	}
	if err := e.blocker.Restore(ctx, e.config); err != nil {
		return err
	}
	e.ctx, e.cancel = context.WithCancel(ctx)
	e.running = true
	e.startedAt = time.Now().UTC()
	e.startEnabledLocked()
	go e.maintenance(e.ctx)
	e.logger.Write("系统", "服务已启动", "后台监听与管理接口已启动。", "", 0, 0)
	return nil
}

func (e *Engine) Stop() {
	e.mu.Lock()
	if !e.running {
		e.mu.Unlock()
		_ = e.blocker.Flush()
		return
	}
	e.cancel()
	e.stopListenersLocked()
	e.running = false
	e.mu.Unlock()

	done := make(chan struct{})
	go func() {
		e.handlers.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		e.logger.Write("系统", "停止等待超时", "仍有连接处理任务未退出。", "", 0, 0)
	}
	if err := e.blocker.Flush(); err != nil {
		e.logger.Write("系统", "状态保存失败", err.Error(), "", 0, 0)
	}
	e.logger.Write("系统", "服务已停止", "监听已停止；已有防火墙封禁规则保持不变。", "", 0, 0)
}

func (e *Engine) Reload() error {
	configuration, err := e.configStore.Load()
	if err != nil {
		return err
	}
	return e.ApplyConfiguration(configuration)
}

func (e *Engine) ApplyConfiguration(configuration model.Configuration) error {
	if err := configuration.Validate(); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	old := e.config.Copy()
	if err := e.configStore.Save(configuration); err != nil {
		return err
	}
	if err := e.blocker.UpdateProtection(configuration.ProtectedAddresses); err != nil {
		return err
	}
	e.config = configuration.Copy()
	if e.running && old.SimulateFirewall && !configuration.SimulateFirewall {
		if err := e.blocker.Restore(e.ctx, configuration); err != nil {
			e.config = old.Copy()
			_ = e.configStore.Save(old)
			_ = e.blocker.UpdateProtection(old.ProtectedAddresses)
			e.logger.Write("防火墙", "真实模式启用失败", err.Error()+"；配置已回滚。", "", 0, 0)
			return err
		}
	}
	e.logConfigurationChanges(old, configuration)
	if e.running && (old.ListenAddress != configuration.ListenAddress || !reflect.DeepEqual(old.Ports, configuration.Ports)) {
		e.stopListenersLocked()
		e.startEnabledLocked()
	}
	return nil
}

func (e *Engine) Status() model.RuntimeStatus {
	e.mu.RLock()
	defer e.mu.RUnlock()
	status := model.RuntimeStatus{
		Running:       e.running,
		StartedAt:     e.startedAt,
		Configuration: e.config.Copy(),
		BlockedCount:  len(e.blocker.List()),
		Ports:         make([]model.PortRuntimeInfo, 0, len(e.config.Ports)),
	}
	for _, port := range e.config.Ports {
		if active, exists := e.listeners[port.ID]; exists {
			status.Ports = append(status.Ports, active.Snapshot())
			continue
		}
		state, message := "not_started", "未启动"
		if !port.Enabled {
			state, message = "disabled", "已停用"
		}
		status.Ports = append(status.Ports, model.PortRuntimeInfo{PortID: port.ID, Name: port.Name, Port: port.Port, State: state, Message: message})
	}
	return status
}

func (e *Engine) Blocked() []model.BlockRecord { return e.blocker.List() }

func (e *Engine) Unblock(ctx context.Context, address string) error {
	return e.blocker.Unblock(ctx, address, false)
}

func (e *Engine) UnblockAll(ctx context.Context) (int, error) {
	return e.blocker.UnblockAll(ctx)
}

func (e *Engine) startEnabledLocked() {
	for _, port := range e.config.Ports {
		if !port.Enabled {
			continue
		}
		active := listener.New(port, e.config.ListenAddress, e.dispatch)
		e.listeners[port.ID] = active
		status := active.Start(e.ctx)
		action := "监听已启动"
		if status.State == "occupied" {
			action = "端口被占用"
		} else if status.State == "error" {
			action = "监听启动失败"
		}
		e.logger.Write("监听", action, status.Message, "", 0, port.Port)
	}
}

func (e *Engine) stopListenersLocked() {
	ids := make([]string, 0, len(e.listeners))
	for id := range e.listeners {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		active := e.listeners[id]
		status := active.Snapshot()
		active.Stop()
		if status.State == "listening" || status.State == "error" {
			e.logger.Write("监听", "监听已停止", fmt.Sprintf("TCP %d 已停止。", status.Port), "", 0, status.Port)
		}
	}
	e.listeners = make(map[string]*listener.Listener)
}

func (e *Engine) dispatch(connection listener.Connection) {
	select {
	case e.slots <- struct{}{}:
		e.handlers.Add(1)
		go func() {
			defer e.handlers.Done()
			defer func() { <-e.slots }()
			e.processConnection(connection)
		}()
	default:
		e.logger.Write("访问", "处理队列已满", "连接已关闭，未执行封禁操作。", connection.Address.String(), connection.SourcePort, connection.Port)
	}
}

func (e *Engine) processConnection(connection listener.Connection) {
	e.mu.RLock()
	configuration := e.config.Copy()
	ctx := e.ctx
	e.mu.RUnlock()
	if e.rate.Allow(connection.Address, time.Now()) {
		e.logger.Write("访问", "TCP 连接", "捕获到来源连接。", connection.Address.String(), connection.SourcePort, connection.Port)
	}
	if ctx != nil {
		_ = e.blocker.Block(ctx, connection.Address, connection.SourcePort, connection.Port, configuration)
	}
}

func (e *Engine) maintenance(ctx context.Context) {
	expireTicker := time.NewTicker(time.Second)
	flushTicker := time.NewTicker(15 * time.Second)
	cleanupTicker := time.NewTicker(time.Hour)
	defer expireTicker.Stop()
	defer flushTicker.Stop()
	defer cleanupTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-expireTicker.C:
			operationContext, cancel := context.WithTimeout(ctx, 15*time.Second)
			if err := e.blocker.Expire(operationContext); err != nil && ctx.Err() == nil {
				e.logger.Write("封禁", "到期处理失败", err.Error(), "", 0, 0)
			}
			cancel()
		case <-flushTicker.C:
			if err := e.blocker.Flush(); err != nil {
				e.logger.Write("系统", "状态保存失败", err.Error(), "", 0, 0)
			}
		case <-cleanupTicker.C:
			e.mu.RLock()
			days := e.config.LogRetentionDays
			e.mu.RUnlock()
			if err := e.logger.Cleanup(days); err != nil {
				e.logger.Write("日志", "清理失败", err.Error(), "", 0, 0)
			}
		}
	}
}

func (e *Engine) logConfigurationChanges(old, new model.Configuration) {
	oldPorts := make(map[string]model.PortConfig, len(old.Ports))
	newPorts := make(map[string]model.PortConfig, len(new.Ports))
	for _, port := range old.Ports {
		oldPorts[port.ID] = port
	}
	for _, port := range new.Ports {
		newPorts[port.ID] = port
		previous, exists := oldPorts[port.ID]
		if !exists {
			e.logger.Write("配置", "新增端口", fmt.Sprintf("%s TCP %d，启用=%t", port.Name, port.Port, port.Enabled), "", 0, port.Port)
		} else if previous != port {
			e.logger.Write("配置", "修改端口", fmt.Sprintf("%s：TCP %d → %d，启用 %t → %t", port.Name, previous.Port, port.Port, previous.Enabled, port.Enabled), "", 0, port.Port)
		}
	}
	for _, port := range old.Ports {
		if _, exists := newPorts[port.ID]; !exists {
			e.logger.Write("配置", "删除端口", fmt.Sprintf("%s TCP %d", port.Name, port.Port), "", 0, port.Port)
		}
	}
	if old.AutoBlock != new.AutoBlock || old.SimulateFirewall != new.SimulateFirewall || old.BlockDuration != new.BlockDuration {
		e.logger.Write("配置", "封禁策略变更", fmt.Sprintf("自动封禁=%t，模拟模式=%t，期限=%s", new.AutoBlock, new.SimulateFirewall, new.BlockDuration), "", 0, 0)
	}
	if !reflect.DeepEqual(old.ProtectedAddresses, new.ProtectedAddresses) {
		e.logger.Write("配置", "保护范围变更", fmt.Sprintf("保护地址/CIDR 共 %d 项。", len(new.ProtectedAddresses)), "", 0, 0)
	}
	if old.ListenAddress != new.ListenAddress || old.LogRetentionDays != new.LogRetentionDays || old.MaxBlockedAddresses != new.MaxBlockedAddresses {
		e.logger.Write("配置", "运行参数变更", fmt.Sprintf("监听地址=%q，日志保留=%d 天，封禁上限=%d", new.ListenAddress, new.LogRetentionDays, new.MaxBlockedAddresses), "", 0, 0)
	}
}

type eventRateLimiter struct {
	mu          sync.Mutex
	last        map[netip.Addr]time.Time
	lastCleanup time.Time
}

func newEventRateLimiter() *eventRateLimiter {
	return &eventRateLimiter{last: make(map[netip.Addr]time.Time), lastCleanup: time.Now()}
}

func (r *eventRateLimiter) Allow(address netip.Addr, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now.Sub(r.lastCleanup) > time.Minute {
		for key, stamp := range r.last {
			if now.Sub(stamp) > 5*time.Minute {
				delete(r.last, key)
			}
		}
		r.lastCleanup = now
	}
	stamp, exists := r.last[address]
	if exists {
		if now.Sub(stamp) < time.Second {
			return false
		}
	} else if len(r.last) >= 10000 {
		return false
	}
	r.last[address] = now
	return true
}
