package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

type testServer struct {
	*httptest.Server
}

func newTestServer(t *testing.T, calls *atomic.Int32, prompts *atomic.Value, content string) *testServer {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var payload struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&payload)
		if len(payload.Messages) > 0 {
			if previous, _ := prompts.Load().(string); previous != "" {
				prompts.Store(previous + "\n" + payload.Messages[len(payload.Messages)-1].Content)
			} else {
				prompts.Store(payload.Messages[len(payload.Messages)-1].Content)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{"content": content}}},
		})
	}))
	return &testServer{Server: ts}
}
