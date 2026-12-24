package llm

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/kashif821/phantm/internal/config"
)

var (
	ErrUntrustedProvider = errors.New("untrusted LLM provider")
	ErrMalformedModel    = errors.New("malformed model ID")
	ErrMissingAPIKey     = errors.New("missing API key")
	ErrAuth              = errors.New("authentication failed")
	ErrRateLimit         = errors.New("rate limit")
	ErrTimeout           = errors.New("request timed out")
	ErrNetwork           = errors.New("network error")
	ErrEmptyResponse     = errors.New("empty model response")
	ErrInvalidResponse   = errors.New("invalid model response")
	ErrBadRequest        = errors.New("model request rejected")
)

type Provider struct {
	Name    string
	BaseURL string
	EnvKey  string
}

var providers = map[string]Provider{
	"nvidia_nim": {
		Name:    "nvidia_nim",
		BaseURL: "https://integrate.api.nvidia.com/v1",
		EnvKey:  "NVIDIA_NIM_API_KEY",
	},
	"openrouter": {
		Name:    "openrouter",
		BaseURL: "https://openrouter.ai/api/v1",
		EnvKey:  "OPENROUTER_API_KEY",
	},
	"openai": {
		Name:    "openai",
		BaseURL: "https://api.openai.com/v1",
		EnvKey:  "OPENAI_API_KEY",
	},
	"deepseek": {
		Name:    "deepseek",
		BaseURL: "https://api.deepseek.com/v1",
		EnvKey:  "DEEPSEEK_API_KEY",
	},
	"groq": {
		Name:    "groq",
		BaseURL: "https://api.groq.com/openai/v1",
		EnvKey:  "GROQ_API_KEY",
	},
}

var modelIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]*$`)

// ParseModel splits a configured model into its provider and provider-native model ID.
func ParseModel(model string) (Provider, string, error) {
	providerName, modelID, ok := strings.Cut(model, "/")
	if !ok || providerName == "" || modelID == "" {
		return Provider{}, "", fmt.Errorf("%w: %q", ErrMalformedModel, model)
	}
	provider, ok := providers[strings.ToLower(providerName)]
	if !ok {
		return Provider{}, "", fmt.Errorf("%w: %q", ErrUntrustedProvider, providerName)
	}
	if len(modelID) > 200 ||
		strings.Contains(modelID, "..") ||
		strings.Contains(modelID, "//") ||
		strings.HasSuffix(modelID, "/") ||
		!modelIDRE.MatchString(modelID) {
		return Provider{}, "", fmt.Errorf("%w: %q", ErrMalformedModel, modelID)
	}
	return provider, modelID, nil
}

func (p Provider) BaseURLEnv() string {
	return strings.TrimSuffix(p.EnvKey, "_API_KEY") + "_BASE_URL"
}

func (p Provider) Endpoint() (string, error) {
	raw := p.BaseURL
	if override := strings.TrimSpace(os.Getenv(p.BaseURLEnv())); override != "" {
		raw = override
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%w: invalid %s", ErrNetwork, p.BaseURLEnv())
	}
	return strings.TrimRight(u.String(), "/") + "/chat/completions", nil
}

func (p Provider) APIKey() (string, error) {
	if value := os.Getenv(p.EnvKey); value != "" {
		return value, nil
	}
	envPath, err := config.EnvFile()
	if err == nil {
		if values, readErr := config.ReadEnvFile(envPath); readErr == nil {
			if value := values[p.EnvKey]; value != "" {
				return value, nil
			}
		}
	}
	return "", fmt.Errorf("%w: set %s in ~/.phantm/.env", ErrMissingAPIKey, p.EnvKey)
}
