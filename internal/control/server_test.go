package control

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSocketLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control.sock")
	server := NewServer(path, nil)
	network, err := server.Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		network.Close()
		os.Remove(path)
	}()
	if _, err := NewServer(path, nil).Listen(); err == nil {
		t.Fatal("运行中的管理 socket 不应被第二个实例替换")
	}
	if err := network.Close(); err != nil {
		t.Fatal(err)
	}
	// 已关闭但未删除的 socket 应由下一次启动清理。
	stale := NewServer(path, nil)
	replacement, err := stale.Listen()
	if err != nil {
		t.Fatal(err)
	}
	_ = replacement.Close()
	_ = os.Remove(path)
}

func TestSocketDoesNotRemoveRegularFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control.sock")
	if err := os.WriteFile(path, []byte("do not remove"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewServer(path, nil).Listen(); err == nil {
		t.Fatal("普通文件不应被当作残留 socket 删除")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("普通文件被删除：%v", err)
	}
}

func TestSocketMode(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("Windows 不支持 Unix 权限位检查")
	}
	path := filepath.Join(t.TempDir(), "control.sock")
	network, err := NewServer(path, nil).Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer network.Close()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("socket 权限 = %o，应为 600", info.Mode().Perm())
	}
}
