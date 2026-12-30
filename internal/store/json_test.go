package store

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfigStoreRoundTripAndInitDoesNotOverwrite(t *testing.T) {
	directory := t.TempDir()
	configurationStore := NewConfigStore(directory)
	created, err := configurationStore.Init()
	if err != nil || !created {
		t.Fatalf("初始化配置：created=%t, err=%v", created, err)
	}
	configuration, err := configurationStore.Load()
	if err != nil {
		t.Fatal(err)
	}
	configuration.AutoBlock = false
	if err := configurationStore.Save(configuration); err != nil {
		t.Fatal(err)
	}
	created, err = configurationStore.Init()
	if err != nil || created {
		t.Fatalf("重复初始化不应覆盖：created=%t, err=%v", created, err)
	}
	loaded, err := configurationStore.Load()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.AutoBlock {
		t.Fatal("已有配置被重复初始化覆盖")
	}
}

func TestConfigStoreRejectsUnknownFields(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "config.json")
	if err := os.WriteFile(path, []byte(`{"schema_version":1,"unknown":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := (ConfigStore{Path: path}).Load(); err == nil {
		t.Fatal("未知配置字段应被拒绝")
	}
}
