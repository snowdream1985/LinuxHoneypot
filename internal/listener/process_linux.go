//go:build linux

package listener

import (
	"context"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var processPattern = regexp.MustCompile(`\(\("([^"]+)",pid=([0-9]+)`)

func processDescription(port int) string {
	path, err := exec.LookPath("ss")
	if err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, path, "-ltnp").Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(output), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || !localPort(fields[3], port) {
			continue
		}
		if match := processPattern.FindStringSubmatch(line); len(match) == 3 {
			return "进程 " + match[1] + "，PID " + match[2]
		}
		return "占用进程信息需要更高权限"
	}
	return ""
}

func localPort(endpoint string, port int) bool {
	separator := strings.LastIndex(endpoint, ":")
	if separator < 0 || separator == len(endpoint)-1 {
		return false
	}
	value, err := strconv.Atoi(endpoint[separator+1:])
	return err == nil && value == port
}
