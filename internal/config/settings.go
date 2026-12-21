package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

const (
	maxConfigDepth    = 10
	maxConfigFileSize = 1 << 20
)

// Secret stores a credential while keeping formatted output redacted.
type Secret string

func (s Secret) String() string {
	if s == "" {
		return "[UNSET]"
	}
	return "********"
}

func (s Secret) GoString() string {
	return s.String()
}

func (s Secret) Reveal() string {
	return string(s)
}

func (s Secret) IsSet() bool {
	return s != ""
}

type Settings struct {
	GithubToken             Secret
	VirusTotalAPIKey        Secret
	AbuseIPDBAPIKey         Secret
	NVDAPIKey               Secret
	DefaultModel            string
	CacheVirusTotalTTLHours int
	CacheAbuseIPDBTTLHours  int
	CacheNVDTTLDays         int
}

func Defaults() Settings {
	return Settings{
		DefaultModel:            DefaultModel,
		CacheVirusTotalTTLHours: 24,
		CacheAbuseIPDBTTLHours:  48,
		CacheNVDTTLDays:         7,
	}
}

func (s Settings) String() string {
	return fmt.Sprintf(
		"Settings{DefaultModel:%s GithubToken:%s VirusTotalAPIKey:%s AbuseIPDBAPIKey:%s NVDAPIKey:%s CacheVirusTotalTTLHours:%d CacheAbuseIPDBTTLHours:%d CacheNVDTTLDays:%d}",
		s.DefaultModel,
		s.GithubToken,
		s.VirusTotalAPIKey,
		s.AbuseIPDBAPIKey,
		s.NVDAPIKey,
		s.CacheVirusTotalTTLHours,
		s.CacheAbuseIPDBTTLHours,
		s.CacheNVDTTLDays,
	)
}

func Load() (Settings, error) {
	configPath, err := ConfigFile()
	if err != nil {
		return Settings{}, err
	}
	envPath, err := EnvFile()
	if err != nil {
		return Settings{}, err
	}
	return load(configPath, envPath, os.Environ())
}

func load(configPath, envPath string, environ []string) (Settings, error) {
	settings := Defaults()

	values, err := loadTOML(configPath)
	if err != nil {
		return Settings{}, err
	}
	if err := applyValues(&settings, values); err != nil {
		return Settings{}, err
	}

	fileEnv, err := ReadEnvFile(envPath)
	if err != nil {
		return Settings{}, err
	}
	if err := applyEnvironment(&settings, fileEnv); err != nil {
		return Settings{}, err
	}

	processEnv := make(map[string]string, len(environ))
	for _, entry := range environ {
		key, value, ok := strings.Cut(entry, "=")
		if ok {
			processEnv[key] = value
		}
	}
	if err := applyEnvironment(&settings, processEnv); err != nil {
		return Settings{}, err
	}
	return settings, nil
}

func loadTOML(path string) (map[string]any, error) {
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

	var raw map[string]any
	if err := toml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	flat := make(map[string]any)
	if err := flatten("", raw, 0, flat); err != nil {
		return nil, err
	}
	return flat, nil
}

func flatten(prefix string, value any, depth int, out map[string]any) error {
	if depth > maxConfigDepth {
		return errors.New("security violation: configuration nesting is too deep")
	}
	table, ok := value.(map[string]any)
	if !ok {
		if prefix != "" {
			out[strings.ToLower(prefix)] = value
		}
		return nil
	}
	for key, child := range table {
		next := key
		if prefix != "" {
			next = prefix + "_" + key
		}
		if err := flatten(next, child, depth+1, out); err != nil {
			return err
		}
	}
	return nil
}

func applyEnvironment(settings *Settings, env map[string]string) error {
	for key, value := range env {
		if len(key) <= len("PHANTM_") || !strings.EqualFold(key[:len("PHANTM_")], "PHANTM_") {
			continue
		}
		field := strings.ToLower(key[len("PHANTM_"):])
		if err := settings.apply(field, value); err != nil {
			return err
		}
	}
	return nil
}

func applyValues(settings *Settings, values map[string]any) error {
	for key, value := range values {
		if err := settings.apply(strings.ToLower(key), value); err != nil {
			return err
		}
	}
	return nil
}

func (s *Settings) apply(key string, raw any) error {
	switch key {
	case "github_token":
		value, err := stringValue(key, raw)
		if err != nil {
			return err
		}
		s.GithubToken = Secret(value)
	case "virustotal_api_key":
		value, err := stringValue(key, raw)
		if err != nil {
			return err
		}
		s.VirusTotalAPIKey = Secret(value)
	case "abuseipdb_api_key":
		value, err := stringValue(key, raw)
		if err != nil {
			return err
		}
		s.AbuseIPDBAPIKey = Secret(value)
	case "nvd_api_key":
		value, err := stringValue(key, raw)
		if err != nil {
			return err
		}
		s.NVDAPIKey = Secret(value)
	case "default_model":
		value, err := stringValue(key, raw)
		if err != nil {
			return err
		}
		s.DefaultModel = value
	case "cache_virustotal_ttl_hours":
		value, err := intValue(key, raw)
		if err != nil {
			return err
		}
		s.CacheVirusTotalTTLHours = value
	case "cache_abuseipdb_ttl_hours":
		value, err := intValue(key, raw)
		if err != nil {
			return err
		}
		s.CacheAbuseIPDBTTLHours = value
	case "cache_nvd_ttl_days":
		value, err := intValue(key, raw)
		if err != nil {
			return err
		}
		s.CacheNVDTTLDays = value
	}
	return nil
}

func stringValue(key string, raw any) (string, error) {
	value, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("invalid value for %s: expected string", key)
	}
	return value, nil
}

func intValue(key string, raw any) (int, error) {
	switch value := raw.(type) {
	case int:
		return value, nil
	case int64:
		return int(value), nil
	case uint64:
		return int(value), nil
	case float64:
		if value != float64(int(value)) {
			return 0, fmt.Errorf("invalid value for %s: expected integer", key)
		}
		return int(value), nil
	case string:
		parsed, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil {
			return 0, fmt.Errorf("invalid value for %s: expected integer", key)
		}
		return parsed, nil
	default:
		return 0, fmt.Errorf("invalid value for %s: expected integer", key)
	}
}
