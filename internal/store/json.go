package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"linuxhoneypot/internal/model"
)

func ReadJSON(path string, destination any) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()

	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return fmt.Errorf("解析 %s：%w", path, err)
	}
	if err := ensureEOF(decoder); err != nil {
		return fmt.Errorf("解析 %s：%w", path, err)
	}
	return nil
}

func ensureEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return fmt.Errorf("文件包含多个 JSON 值")
		}
		return err
	}
	return nil
}

func WriteJSONAtomic(path string, value any, permission os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return fmt.Errorf("创建数据目录：%w", err)
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".linuxhoneypot-*")
	if err != nil {
		return fmt.Errorf("创建临时文件：%w", err)
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)

	if err := temporary.Chmod(permission); err != nil {
		temporary.Close()
		return fmt.Errorf("设置文件权限：%w", err)
	}
	encoder := json.NewEncoder(temporary)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		temporary.Close()
		return fmt.Errorf("编码 JSON：%w", err)
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return fmt.Errorf("同步临时文件：%w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("关闭临时文件：%w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("替换 %s：%w", path, err)
	}
	if runtime.GOOS != "windows" {
		if directory, err := os.Open(filepath.Dir(path)); err == nil {
			_ = directory.Sync()
			_ = directory.Close()
		}
	}
	return nil
}

type ConfigStore struct {
	Path string
}

func NewConfigStore(dataDirectory string) ConfigStore {
	return ConfigStore{Path: filepath.Join(dataDirectory, "config.json")}
}

func (s ConfigStore) Init() (bool, error) {
	if _, err := os.Stat(s.Path); err == nil {
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	configuration := model.DefaultConfiguration()
	if err := s.Save(configuration); err != nil {
		return false, err
	}
	return true, nil
}

func (s ConfigStore) Load() (model.Configuration, error) {
	var configuration model.Configuration
	if err := ReadJSON(s.Path, &configuration); err != nil {
		return model.Configuration{}, err
	}
	if err := configuration.Validate(); err != nil {
		return model.Configuration{}, fmt.Errorf("配置校验失败：%w", err)
	}
	return configuration, nil
}

func (s ConfigStore) Save(configuration model.Configuration) error {
	if err := configuration.Validate(); err != nil {
		return fmt.Errorf("配置校验失败：%w", err)
	}
	return WriteJSONAtomic(s.Path, configuration.Copy(), 0640)
}
