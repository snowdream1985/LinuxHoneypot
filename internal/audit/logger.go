package audit

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"linuxhoneypot/internal/model"
)

type Logger struct {
	mu            sync.Mutex
	directory     string
	retentionDays int
}

type Filter struct {
	Limit    int
	IP       string
	Port     *int
	Category string
	Since    *time.Time
}

func NewLogger(directory string, retentionDays int) (*Logger, error) {
	if err := os.MkdirAll(directory, 0750); err != nil {
		return nil, fmt.Errorf("创建日志目录：%w", err)
	}
	logger := &Logger{directory: directory, retentionDays: retentionDays}
	if err := logger.Cleanup(retentionDays); err != nil {
		return nil, err
	}
	return logger, nil
}

func (l *Logger) Write(category, action, message, sourceAddress string, sourcePort, port int) {
	entry := model.LogEntry{
		Timestamp:     time.Now().UTC(),
		Category:      category,
		Action:        action,
		Message:       message,
		SourceAddress: sourceAddress,
		SourcePort:    sourcePort,
		Port:          port,
	}
	if err := l.WriteEntry(entry); err != nil {
		fmt.Fprintf(os.Stderr, "写入审计日志失败：%v\n", err)
	}
}

func (l *Logger) WriteEntry(entry model.LogEntry) error {
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	}
	encoded, err := json.Marshal(entry)
	if err != nil {
		return err
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	path := filepath.Join(l.directory, "audit-"+entry.Timestamp.UTC().Format("2006-01-02")+".jsonl")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0640)
	if err != nil {
		return err
	}
	if _, err := file.Write(append(encoded, '\n')); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}

func (l *Logger) ReadRecent(filter Filter) ([]model.LogEntry, error) {
	if filter.Limit <= 0 {
		filter.Limit = 100
	}
	if filter.Limit > 10000 {
		filter.Limit = 10000
	}
	paths, err := l.logPaths()
	if err != nil {
		return nil, err
	}
	entries := make([]model.LogEntry, 0, filter.Limit)
	for _, path := range paths {
		if err := l.readFile(path, filter, &entries); err != nil {
			return nil, err
		}
	}
	return entries, nil
}

func (l *Logger) readFile(path string, filter Filter, entries *[]model.LogEntry) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		var entry model.LogEntry
		if json.Unmarshal(scanner.Bytes(), &entry) != nil || !matches(entry, filter) {
			continue
		}
		if len(*entries) < filter.Limit {
			*entries = append(*entries, entry)
			continue
		}
		copy(*entries, (*entries)[1:])
		(*entries)[filter.Limit-1] = entry
	}
	return scanner.Err()
}

func matches(entry model.LogEntry, filter Filter) bool {
	if filter.IP != "" && entry.SourceAddress != filter.IP {
		return false
	}
	if filter.Port != nil && entry.Port != *filter.Port {
		return false
	}
	if filter.Category != "" && !strings.EqualFold(entry.Category, filter.Category) {
		return false
	}
	return filter.Since == nil || !entry.Timestamp.Before(*filter.Since)
}

func (l *Logger) Cleanup(retentionDays int) error {
	if retentionDays <= 0 {
		return nil
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -retentionDays)
	paths, err := l.logPaths()
	if err != nil {
		return err
	}
	for _, path := range paths {
		date := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(path), "audit-"), ".jsonl")
		stamp, err := time.Parse("2006-01-02", date)
		if err == nil && stamp.Before(cutoff) {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("清理旧日志：%w", err)
			}
		}
	}
	return nil
}

func (l *Logger) logPaths() ([]string, error) {
	entries, err := os.ReadDir(l.directory)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	paths := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasPrefix(name, "audit-") || !strings.HasSuffix(name, ".jsonl") {
			continue
		}
		date := strings.TrimSuffix(strings.TrimPrefix(name, "audit-"), ".jsonl")
		if _, err := time.Parse("2006-01-02", date); err == nil {
			paths = append(paths, filepath.Join(l.directory, name))
		}
	}
	sort.Strings(paths)
	return paths, nil
}
