package llm

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseModel(t *testing.T) {
	provider, modelID, err := ParseModel("nvidia_nim/meta/llama-3.1-8b-instruct")
	if err != nil {
		t.Fatalf("ParseModel: %v", err)
	}
	if provider.Name != "nvidia_nim" || modelID != "meta/llama-3.1-8b-instruct" {
		t.Fatalf("provider=%q model=%q", provider.Name, modelID)
	}

	for _, tc := range []struct {
		model string
		want  error
	}{
		{"cerebras/zai-glm-4.7", ErrUntrustedProvider},
		{"unknown/deepseek-v3", ErrUntrustedProvider},
		{"nvidia_nim/../../etc/passwd", ErrMalformedModel},
		{"nvidia_nim/meta//llama", ErrMalformedModel},
		{"nvidia_nim/", ErrMalformedModel},
		{"missing-slash", ErrMalformedModel},
	} {
		if _, _, err := ParseModel(tc.model); !errors.Is(err, tc.want) {
			t.Errorf("ParseModel(%q) err = %v, want %v", tc.model, err, tc.want)
		}
	}
}

func TestProviderEndpointOverride(t *testing.T) {
	provider, _, err := ParseModel("nvidia_nim/meta/llama-3.1-8b-instruct")
	if err != nil {
		t.Fatal(err)
	}
	if endpoint, err := provider.Endpoint(); err != nil || endpoint != "https://integrate.api.nvidia.com/v1/chat/completions" {
		t.Fatalf("default endpoint = %q, err = %v", endpoint, err)
	}

	t.Setenv("NVIDIA_NIM_BASE_URL", "https://nim.local/v1/")
	endpoint, err := provider.Endpoint()
	if err != nil || endpoint != "https://nim.local/v1/chat/completions" {
		t.Fatalf("override endpoint = %q, err = %v", endpoint, err)
	}

	for _, invalid := range []string{"ftp://nim.local/v1", "https://user:pass@nim.local/v1", "https://nim.local/v1?x=1"} {
		t.Setenv("NVIDIA_NIM_BASE_URL", invalid)
		if _, err := provider.Endpoint(); !errors.Is(err, ErrNetwork) {
			t.Errorf("Endpoint(%q) err = %v, want ErrNetwork", invalid, err)
		}
	}
}

func TestProviderAPIKeySources(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("NVIDIA_NIM_API_KEY", "")

	provider, _, err := ParseModel("nvidia_nim/meta/llama-3.1-8b-instruct")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.APIKey(); !errors.Is(err, ErrMissingAPIKey) || !strings.Contains(err.Error(), "NVIDIA_NIM_API_KEY") {
		t.Fatalf("missing key err = %v", err)
	}

	dir := filepath.Join(home, ".phantm")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("NVIDIA_NIM_API_KEY=dotenv-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := provider.APIKey()
	if err != nil || key != "dotenv-key" {
		t.Fatalf("dotenv key = %q, err = %v", key, err)
	}

	t.Setenv("NVIDIA_NIM_API_KEY", "process-key")
	key, err = provider.APIKey()
	if err != nil || key != "process-key" {
		t.Fatalf("process key = %q, err = %v", key, err)
	}
}

func TestCompleteSendsOpenAICompatibleRequest(t *testing.T) {
	var got map[string]any
	var auth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("path = %q", r.URL.Path)
		}
		auth = r.Header.Get("Authorization")
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode request: %v", err)
		}
		got = payload
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"[{\"severity\":\"HIGH\",\"type\":\"RCE\",\"description\":\"bad\",\"line\":5}]"}}]}`)
	}))
	defer server.Close()

	t.Setenv("NVIDIA_NIM_API_KEY", "test-key")
	t.Setenv("NVIDIA_NIM_BASE_URL", server.URL+"/v1")
	client := NewClient()
	content, err := client.Complete(context.Background(), "system", "user prompt", "nvidia_nim/meta/llama-3.1-8b-instruct")
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if !strings.Contains(content, "HIGH") {
		t.Fatalf("content = %q", content)
	}
	if auth != "Bearer test-key" {
		t.Fatalf("authorization = %q", auth)
	}
	if got["model"] != "meta/llama-3.1-8b-instruct" {
		t.Fatalf("model sent = %v", got["model"])
	}
	messages, _ := got["messages"].([]any)
	if len(messages) != 2 {
		t.Fatalf("messages = %#v", got["messages"])
	}
}

func TestCompleteRetriesTransientErrors(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls < 3 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"[]"}}]}`)
	}))
	defer server.Close()

	t.Setenv("NVIDIA_NIM_API_KEY", "key")
	t.Setenv("NVIDIA_NIM_BASE_URL", server.URL)
	client := &Client{HTTPClient: server.Client(), MaxRetries: 2, Sleep: func(context.Context, time.Duration) error { return nil }}
	content, err := client.Complete(context.Background(), "s", "u", "nvidia_nim/meta/test-model")
	if err != nil || content != "[]" {
		t.Fatalf("content=%q err=%v", content, err)
	}
	if calls != 3 {
		t.Fatalf("calls = %d, want 3", calls)
	}
}

func TestCompleteClassifiesErrors(t *testing.T) {
	t.Run("auth", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer server.Close()
		t.Setenv("NVIDIA_NIM_API_KEY", "super-secret-key")
		t.Setenv("NVIDIA_NIM_BASE_URL", server.URL)
		client := &Client{HTTPClient: server.Client(), MaxRetries: 2, Sleep: func(context.Context, time.Duration) error { return nil }}
		_, err := client.Complete(context.Background(), "s", "u", "nvidia_nim/meta/test-model")
		if !errors.Is(err, ErrAuth) {
			t.Fatalf("err = %v, want ErrAuth", err)
		}
		if strings.Contains(err.Error(), "super-secret-key") {
			t.Fatalf("error leaked API key: %v", err)
		}
	})

	t.Run("rate limit exhausts retries", func(t *testing.T) {
		calls := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		defer server.Close()
		t.Setenv("NVIDIA_NIM_API_KEY", "key")
		t.Setenv("NVIDIA_NIM_BASE_URL", server.URL)
		client := &Client{HTTPClient: server.Client(), MaxRetries: 2, Sleep: func(context.Context, time.Duration) error { return nil }}
		_, err := client.Complete(context.Background(), "s", "u", "nvidia_nim/meta/test-model")
		if !errors.Is(err, ErrRateLimit) || calls != 3 {
			t.Fatalf("err=%v calls=%d", err, calls)
		}
	})

	t.Run("bad request is not retried", func(t *testing.T) {
		calls := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.WriteHeader(http.StatusBadRequest)
		}))
		defer server.Close()
		t.Setenv("NVIDIA_NIM_API_KEY", "key")
		t.Setenv("NVIDIA_NIM_BASE_URL", server.URL)
		client := &Client{HTTPClient: server.Client(), MaxRetries: 2}
		_, err := client.Complete(context.Background(), "s", "u", "nvidia_nim/meta/test-model")
		if !errors.Is(err, ErrBadRequest) || calls != 1 {
			t.Fatalf("err=%v calls=%d", err, calls)
		}
	})

	t.Run("empty choices", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"choices":[]}`)
		}))
		defer server.Close()
		t.Setenv("NVIDIA_NIM_API_KEY", "key")
		t.Setenv("NVIDIA_NIM_BASE_URL", server.URL)
		client := &Client{HTTPClient: server.Client()}
		_, err := client.Complete(context.Background(), "s", "u", "nvidia_nim/meta/test-model")
		if !errors.Is(err, ErrEmptyResponse) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("invalid JSON", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "not json")
		}))
		defer server.Close()
		t.Setenv("NVIDIA_NIM_API_KEY", "key")
		t.Setenv("NVIDIA_NIM_BASE_URL", server.URL)
		client := &Client{HTTPClient: server.Client()}
		_, err := client.Complete(context.Background(), "s", "u", "nvidia_nim/meta/test-model")
		if !errors.Is(err, ErrInvalidResponse) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(200 * time.Millisecond)
			_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"[]"}}]}`)
		}))
		defer server.Close()
		t.Setenv("NVIDIA_NIM_API_KEY", "key")
		t.Setenv("NVIDIA_NIM_BASE_URL", server.URL)
		client := &Client{HTTPClient: &http.Client{Timeout: 20 * time.Millisecond}, MaxRetries: 0}
		_, err := client.Complete(context.Background(), "s", "u", "nvidia_nim/meta/test-model")
		if !errors.Is(err, ErrTimeout) {
			t.Fatalf("err = %v, want ErrTimeout", err)
		}
	})
}

func TestParseFindings(t *testing.T) {
	t.Run("clean JSON", func(t *testing.T) {
		findings, err := ParseFindings(`[{"severity":"HIGH","type":"RCE","description":"bad","line":5,"confidence":"high"}]`, "test.go")
		if err != nil || len(findings) != 1 {
			t.Fatalf("findings=%v err=%v", findings, err)
		}
		if findings[0].Severity != "HIGH" || findings[0].Line != 5 || findings[0].File != "test.go" {
			t.Fatalf("unexpected finding: %+v", findings[0])
		}
	})

	for name, raw := range map[string]string{
		"markdown":    "```json\n[{\"severity\":\"MEDIUM\",\"type\":\"Info\",\"description\":\"test\",\"line\":5}]\n```",
		"prefix":      "Here are the findings:\n[{\"severity\":\"LOW\",\"type\":\"Info\",\"description\":\"minor\",\"line\":5}]",
		"nested code": "Here's my analysis:\n\n```markdown\n# Found\n```\n```json\n[{\"severity\":\"HIGH\",\"type\":\"RCE\",\"description\":\"bad\",\"line\":3}]\n```\nHope this helps!",
		"surrounding": "   \n\nchatter\n[{\"severity\":\"MEDIUM\",\"type\":\"Info\",\"description\":\"leak\",\"line\":3}]\n\nmore chatter",
	} {
		t.Run(name, func(t *testing.T) {
			findings, err := ParseFindings(raw, "test.go")
			if err != nil || len(findings) != 1 {
				t.Fatalf("findings=%v err=%v", findings, err)
			}
		})
	}

	t.Run("single object", func(t *testing.T) {
		findings, err := ParseFindings(`{"severity":"LOW","type":"Info","description":"x","line":3}`, "test.go")
		if err != nil || len(findings) != 1 {
			t.Fatalf("findings=%v err=%v", findings, err)
		}
	})

	t.Run("invalid items filtered", func(t *testing.T) {
		findings, err := ParseFindings(`[{"severity":"BOGUS","type":"x"},{"severity":"low","type":"Info","line":"7"}]`, "test.go")
		if err != nil || len(findings) != 1 || findings[0].Severity != "LOW" || findings[0].Line != 7 {
			t.Fatalf("findings=%+v err=%v", findings, err)
		}
	})

	for name, raw := range map[string]string{
		"empty":          "",
		"garbled":        "!@#$%^&*()\n\nNOT JSON AT ALL",
		"missing close":  `[{"severity":"HIGH","type":"RCE"`,
		"invalid in arr": `[not json]`,
	} {
		t.Run("error "+name, func(t *testing.T) {
			if _, err := ParseFindings(raw, "test.go"); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}
