//go:build linux

package listener

import "testing"

func TestLocalPort(t *testing.T) {
	for _, endpoint := range []string{"127.0.0.1:8080", "[::]:8080", ":::8080"} {
		if !localPort(endpoint, 8080) {
			t.Errorf("未识别本地端点 %q", endpoint)
		}
	}
	if localPort("127.0.0.1:80", 8080) || localPort("invalid", 8080) {
		t.Fatal("不应匹配错误端口或无效端点")
	}
}
