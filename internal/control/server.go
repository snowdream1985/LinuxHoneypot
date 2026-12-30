package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"linuxhoneypot/internal/engine"
	"linuxhoneypot/internal/model"
)

type Server struct {
	socketPath string
	engine     *engine.Engine
}

func NewServer(socketPath string, service *engine.Engine) *Server {
	return &Server{socketPath: socketPath, engine: service}
}

func (s *Server) Run(ctx context.Context) error {
	network, err := s.Listen()
	if err != nil {
		return err
	}
	return s.Serve(ctx, network)
}

func (s *Server) Listen() (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(s.socketPath), 0750); err != nil {
		return nil, fmt.Errorf("创建管理 socket 目录：%w", err)
	}
	if info, err := os.Lstat(s.socketPath); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("管理 socket 路径 %s 已存在且不是 socket，拒绝删除", s.socketPath)
		}
		connection, dialErr := net.DialTimeout("unix", s.socketPath, 500*time.Millisecond)
		if dialErr == nil {
			_ = connection.Close()
			return nil, fmt.Errorf("管理 socket %s 已有运行中的实例", s.socketPath)
		}
		if networkError, ok := dialErr.(net.Error); ok && networkError.Timeout() {
			return nil, fmt.Errorf("管理 socket %s 无响应，拒绝自动清理：%w", s.socketPath, dialErr)
		}
		if err := os.Remove(s.socketPath); err != nil {
			return nil, fmt.Errorf("清理旧管理 socket：%w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	network, err := net.Listen("unix", s.socketPath)
	if err != nil {
		return nil, fmt.Errorf("监听管理 socket：%w（请检查权限或是否已有实例运行）", err)
	}
	if err := os.Chmod(s.socketPath, 0600); err != nil {
		network.Close()
		os.Remove(s.socketPath)
		return nil, fmt.Errorf("设置管理 socket 权限：%w", err)
	}
	return network, nil
}

func (s *Server) Serve(ctx context.Context, network net.Listener) error {
	defer func() {
		network.Close()
		os.Remove(s.socketPath)
	}()
	server := &http.Server{
		Handler:           s.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		MaxHeaderBytes:    32 * 1024,
	}
	go func() {
		<-ctx.Done()
		shutdownContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownContext)
	}()
	if err := server.Serve(network); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (s *Server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/status", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			writeError(writer, http.StatusMethodNotAllowed, "仅支持 GET")
			return
		}
		writeJSON(writer, http.StatusOK, s.engine.Status())
	})
	mux.HandleFunc("/api/config", func(writer http.ResponseWriter, request *http.Request) {
		switch request.Method {
		case http.MethodGet:
			writeJSON(writer, http.StatusOK, s.engine.Status().Configuration)
		case http.MethodPut:
			var configuration model.Configuration
			if err := decode(request, &configuration); err != nil {
				writeError(writer, http.StatusBadRequest, err.Error())
				return
			}
			if err := s.engine.ApplyConfiguration(configuration); err != nil {
				writeError(writer, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(writer, http.StatusOK, s.engine.Status().Configuration)
		default:
			writeError(writer, http.StatusMethodNotAllowed, "仅支持 GET 或 PUT")
		}
	})
	mux.HandleFunc("/api/reload", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writeError(writer, http.StatusMethodNotAllowed, "仅支持 POST")
			return
		}
		if err := s.engine.Reload(); err != nil {
			writeError(writer, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(writer, http.StatusOK, map[string]string{"message": "配置已重新加载"})
	})
	mux.HandleFunc("/api/blocked", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			writeError(writer, http.StatusMethodNotAllowed, "仅支持 GET")
			return
		}
		writeJSON(writer, http.StatusOK, s.engine.Blocked())
	})
	mux.HandleFunc("/api/unblock", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writeError(writer, http.StatusMethodNotAllowed, "仅支持 POST")
			return
		}
		var input struct {
			Address string `json:"address"`
			All     bool   `json:"all"`
		}
		if err := decode(request, &input); err != nil {
			writeError(writer, http.StatusBadRequest, err.Error())
			return
		}
		if input.All {
			count, err := s.engine.UnblockAll(request.Context())
			if err != nil {
				writeError(writer, http.StatusInternalServerError, fmt.Sprintf("已解封 %d 个地址后失败：%v", count, err))
				return
			}
			writeJSON(writer, http.StatusOK, map[string]any{"message": "全部解封完成", "count": count})
			return
		}
		if err := s.engine.Unblock(request.Context(), input.Address); err != nil {
			writeError(writer, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(writer, http.StatusOK, map[string]string{"message": "解封完成"})
	})
	return http.MaxBytesHandler(mux, 1024*1024)
}

func decode(request *http.Request, destination any) error {
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return fmt.Errorf("请求 JSON 无效：%w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return fmt.Errorf("请求包含多个 JSON 值")
	}
	return nil
}

func writeJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}

func writeError(writer http.ResponseWriter, status int, message string) {
	writeJSON(writer, status, map[string]string{"error": message})
}
