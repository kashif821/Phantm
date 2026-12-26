package app

import (
	"fmt"
	"sort"
	"strings"
)

// ServerConfig describes local service settings for the demo application.
type ServerConfig struct {
	Host         string
	Port         int
	ReadTimeout  int
	WriteTimeout int
	EnableCORS   bool
	Environment  string
}

// DefaultServerConfig returns conservative local defaults.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:         "127.0.0.1",
		Port:         8080,
		ReadTimeout:  5,
		WriteTimeout: 10,
		EnableCORS:   false,
		Environment:  "development",
	}
}

// Validate checks configuration bounds without performing any I/O.
func (c ServerConfig) Validate() error {
	if strings.TrimSpace(c.Host) == "" {
		return fmt.Errorf("host is required")
	}
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("port out of range: %d", c.Port)
	}
	if c.ReadTimeout < 0 || c.WriteTimeout < 0 {
		return fmt.Errorf("timeouts must not be negative")
	}
	switch c.Environment {
	case "development", "staging", "production":
	default:
		return fmt.Errorf("unknown environment: %q", c.Environment)
	}
	return nil
}

// Address formats the host and port for a local listener.
func (c ServerConfig) Address() string {
	return fmt.Sprintf("%s:%d", c.Host, c.Port)
}

// SortedKeys returns map keys in deterministic order.
func SortedKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// JoinLabels builds a comma-separated label list from a map.
func JoinLabels(labels map[string]string) string {
	keys := SortedKeys(labels)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, key+"="+labels[key])
	}
	return strings.Join(parts, ",")
}
