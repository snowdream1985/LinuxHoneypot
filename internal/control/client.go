package control

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"time"
)

type Client struct {
	socketPath string
	http       *http.Client
}

func NewClient(socketPath string) *Client {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", socketPath)
		},
	}
	return &Client{socketPath: socketPath, http: &http.Client{Transport: transport, Timeout: 30 * time.Second}}
}

func (c *Client) Get(ctx context.Context, path string, destination any) error {
	return c.do(ctx, http.MethodGet, path, nil, destination)
}

func (c *Client) Put(ctx context.Context, path string, input, destination any) error {
	return c.do(ctx, http.MethodPut, path, input, destination)
}

func (c *Client) Post(ctx context.Context, path string, input, destination any) error {
	return c.do(ctx, http.MethodPost, path, input, destination)
}

func (c *Client) Close() { c.http.CloseIdleConnections() }

func (c *Client) do(ctx context.Context, method, path string, input, destination any) error {
	var body *bytes.Reader
	if input == nil {
		body = bytes.NewReader(nil)
	} else {
		encoded, err := json.Marshal(input)
		if err != nil {
			return err
		}
		body = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, body)
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := c.http.Do(request)
	if err != nil {
		return fmt.Errorf("无法连接后台服务（%s）：%w；请先启动服务或检查 socket 权限", c.socketPath, err)
	}
	defer response.Body.Close()
	if response.StatusCode >= 400 {
		var failure struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(response.Body).Decode(&failure)
		if failure.Error == "" {
			failure.Error = response.Status
		}
		return fmt.Errorf("后台操作失败：%s", failure.Error)
	}
	if destination == nil {
		return nil
	}
	if err := json.NewDecoder(response.Body).Decode(destination); err != nil {
		return fmt.Errorf("解析后台响应：%w", err)
	}
	return nil
}
