//go:build !linux

package listener

func processDescription(port int) string {
	return ""
}
