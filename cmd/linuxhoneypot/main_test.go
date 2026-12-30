package main

import (
	"bytes"
	"path/filepath"
	"testing"
	"time"

	"linuxhoneypot/internal/store"
)

func TestVersionAndInitCommands(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := run([]string{"version"}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if stdout.String() != "linuxhoneypot "+version+"\n" {
		t.Fatalf("版本输出错误：%q", stdout.String())
	}
	directory := filepath.Join(t.TempDir(), "data")
	stdout.Reset()
	if err := run([]string{"--data-dir", directory, "init"}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if _, err := store.NewConfigStore(directory).Load(); err != nil {
		t.Fatalf("init 未生成有效配置：%v", err)
	}
}

func TestParseSince(t *testing.T) {
	before := time.Now().Add(-24 * time.Hour)
	stamp, err := parseSince("24h")
	if err != nil {
		t.Fatal(err)
	}
	if stamp.Before(before.Add(-time.Minute)) || stamp.After(before.Add(time.Minute)) {
		t.Fatalf("相对时间解析错误：%s", stamp)
	}
	if _, err := parseSince("not-a-time"); err == nil {
		t.Fatal("无效时间应被拒绝")
	}
}
