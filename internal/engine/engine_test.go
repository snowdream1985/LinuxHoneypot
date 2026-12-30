package engine

import (
	"net/netip"
	"testing"
	"time"
)

func TestEventRateLimiter(t *testing.T) {
	limiter := newEventRateLimiter()
	now := time.Now()
	address := netip.MustParseAddr("203.0.113.1")
	if !limiter.Allow(address, now) {
		t.Fatal("首次事件应允许记录")
	}
	if limiter.Allow(address, now.Add(100*time.Millisecond)) {
		t.Fatal("高频重复事件应被限速")
	}
	if !limiter.Allow(address, now.Add(1100*time.Millisecond)) {
		t.Fatal("限速窗口后应恢复记录")
	}
}
