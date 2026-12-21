package config

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

var ErrDisallowedKey = errors.New("security rejection: configuration key is not permitted")

var allowedKeys = map[string]struct{}{
	"default_model":              {},
	"github_token":               {},
	"virustotal_api_key":         {},
	"abuseipdb_api_key":          {},
	"nvd_api_key":                {},
	"cache_virustotal_ttl_hours": {},
	"cache_abuseipdb_ttl_hours":  {},
	"cache_nvd_ttl_days":         {},
}

func IsAllowedKey(key string) bool {
	_, ok := allowedKeys[key]
	return ok
}

// SetConfigValue validates and writes one allowlisted setting to config.toml.
func SetConfigValue(key, value string) error {
	if !IsAllowedKey(key) {
		return fmt.Errorf("%w: %q", ErrDisallowedKey, key)
	}
	configPath, err := ConfigFile()
	if err != nil {
		return err
	}
	dir, err := Dir()
	if err != nil {
		return err
	}
	if err := ensurePrivateDir(dir); err != nil {
		return err
	}
	return setValueAt(configPath, key, value)
}

func setValueAt(configPath, key, value string) error {
	if !IsAllowedKey(key) {
		return fmt.Errorf("%w: %q", ErrDisallowedKey, key)
	}

	doc, err := readConfigMap(configPath)
	if err != nil {
		return err
	}
	if _, isTable := doc[key].(map[string]any); isTable {
		return fmt.Errorf("cannot set %q because it is a table", key)
	}

	coerced := coerceValue(value)
	if coerced == nil {
		delete(doc, key)
	} else {
		doc[key] = coerced
	}

	encoded, err := toml.Marshal(doc)
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	return writePrivateFile(configPath, encoded)
}

func readConfigMap(path string) (map[string]any, error) {
	info, err := os.Lstat(path)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: %s", ErrSymlink, path)
		}
		if info.IsDir() {
			return nil, fmt.Errorf("config path is a directory: %s", path)
		}
		if info.Size() > maxConfigFileSize {
			return nil, fmt.Errorf("config file is too large: %s", path)
		}
	} else if errors.Is(err, fs.ErrNotExist) {
		return map[string]any{}, nil
	} else {
		return nil, err
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return map[string]any{}, nil
	}
	doc := make(map[string]any)
	if err := toml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	return doc, nil
}

func writePrivateFile(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".phantm-config-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmpName)
		}
	}()

	if err = tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmpName, path); err != nil {
		return err
	}
	return nil
}

func coerceValue(value string) any {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "true", "yes":
		return true
	case "false", "no":
		return false
	case "none", "null":
		return nil
	}
	if parsed, err := strconv.ParseInt(value, 10, 64); err == nil {
		return parsed
	}
	if parsed, err := strconv.ParseFloat(value, 64); err == nil && !math.IsNaN(parsed) && !math.IsInf(parsed, 0) {
		return parsed
	}
	return value
}
