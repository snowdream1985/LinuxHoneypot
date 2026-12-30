package audit

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"linuxhoneypot/internal/model"
)

func TestLoggerFiltersAndReturnsLatest(t *testing.T) {
	logger, err := NewLogger(t.TempDir(), 30)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	entries := []model.LogEntry{
		{Timestamp: now.Add(-2 * time.Second), Category: "访问", Action: "TCP 连接", SourceAddress: "203.0.113.1", Port: 21},
		{Timestamp: now.Add(-time.Second), Category: "配置", Action: "新增端口", Port: 8080},
		{Timestamp: now, Category: "访问", Action: "TCP 连接", SourceAddress: "203.0.113.2", Port: 8080},
	}
	for _, entry := range entries {
		if err := logger.WriteEntry(entry); err != nil {
			t.Fatal(err)
		}
	}
	latest, err := logger.ReadRecent(Filter{Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(latest) != 2 || latest[0].Action != "新增端口" || latest[1].SourceAddress != "203.0.113.2" {
		t.Fatalf("最近日志顺序或内容错误：%+v", latest)
	}
	port := 8080
	filtered, err := logger.ReadRecent(Filter{Limit: 10, Category: "访问", Port: &port})
	if err != nil {
		t.Fatal(err)
	}
	if len(filtered) != 1 || filtered[0].SourceAddress != "203.0.113.2" {
		t.Fatalf("筛选结果错误：%+v", filtered)
	}
}

func TestLoggerCleanup(t *testing.T) {
	directory := t.TempDir()
	logger, err := NewLogger(directory, 0)
	if err != nil {
		t.Fatal(err)
	}
	oldPath := filepath.Join(directory, "audit-2000-01-01.jsonl")
	if err := os.WriteFile(oldPath, []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := logger.Cleanup(30); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(oldPath); !os.IsNotExist(err) {
		t.Fatal("过期日志未清理")
	}
}
