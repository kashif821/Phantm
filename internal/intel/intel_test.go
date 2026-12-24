package intel

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kashif821/phantm/internal/config"
	"github.com/kashif821/phantm/internal/storage"
)

func openTestStore(t *testing.T) *storage.Store {
	t.Helper()
	store, err := storage.Open(filepath.Join(t.TempDir(), "phantm.db"))
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestAbuseIPDBCheckCachesResult(t *testing.T) {
	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Query().Get("ipAddress") != "203.0.113.9" {
			t.Errorf("ipAddress = %q", r.URL.Query().Get("ipAddress"))
		}
		if r.URL.Query().Get("maxAgeInDays") != "90" {
			t.Errorf("maxAgeInDays = %q", r.URL.Query().Get("maxAgeInDays"))
		}
		if r.Header.Get("Key") != "secret" {
			t.Errorf("Key header = %q", r.Header.Get("Key"))
		}
		_, _ = io.WriteString(w, `{"data":{"abuseConfidenceScore":95}}`)
	}))
	defer server.Close()

	store := openTestStore(t)
	client := &AbuseIPDBClient{Store: store, HTTPClient: server.Client(), BaseURL: server.URL + "/check"}
	result, err := client.CheckIP(context.Background(), "203.0.113.9", "secret", 48)
	if err != nil {
		t.Fatalf("CheckIP: %v", err)
	}
	if result["abuseConfidenceScore"] != float64(95) {
		t.Fatalf("score = %v", result["abuseConfidenceScore"])
	}
	if _, err := client.CheckIP(context.Background(), "203.0.113.9", "secret", 48); err != nil {
		t.Fatalf("cached CheckIP: %v", err)
	}
	if calls != 1 {
		t.Fatalf("HTTP calls = %d, want 1", calls)
	}
}

func TestAbuseIPDBStatusErrors(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   error
	}{
		{http.StatusTooManyRequests, ErrRateLimit},
		{http.StatusUnauthorized, ErrAuth},
		{http.StatusInternalServerError, ErrNetwork},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
			}))
			defer server.Close()
			store := openTestStore(t)
			client := &AbuseIPDBClient{Store: store, HTTPClient: server.Client(), BaseURL: server.URL}
			_, err := client.CheckIP(context.Background(), "203.0.113.1", "secret", 48)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestVirusTotalEscapesArtifactAndCaches(t *testing.T) {
	artifact := "http://example.com/a?b=1"
	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		wantPath := "/api/v3/urls/" + url.PathEscape(artifact)
		if r.URL.EscapedPath() != wantPath {
			t.Errorf("path = %q, want %q", r.URL.EscapedPath(), wantPath)
		}
		if r.URL.RawQuery != "" {
			t.Errorf("unexpected query %q", r.URL.RawQuery)
		}
		if r.Header.Get("x-apikey") != "vt-key" {
			t.Errorf("x-apikey = %q", r.Header.Get("x-apikey"))
		}
		_, _ = io.WriteString(w, `{"data":{"attributes":{"last_analysis_stats":{"malicious":3}}}}`)
	}))
	defer server.Close()

	store := openTestStore(t)
	client := &VirusTotalClient{Store: store, HTTPClient: server.Client(), BaseURL: server.URL + "/api/v3"}
	result, err := client.CheckArtifact(context.Background(), artifact, "urls", "vt-key", 24)
	if err != nil {
		t.Fatalf("CheckArtifact: %v", err)
	}
	if maliciousCount(result) != float64(3) {
		t.Fatalf("malicious = %v", maliciousCount(result))
	}
	if _, err := client.CheckArtifact(context.Background(), artifact, "urls", "vt-key", 24); err != nil {
		t.Fatalf("cached CheckArtifact: %v", err)
	}
	if calls != 1 {
		t.Fatalf("HTTP calls = %d, want 1", calls)
	}
}

func TestVirusTotalRejectsInvalidArtifactType(t *testing.T) {
	store := openTestStore(t)
	client := &VirusTotalClient{Store: store}
	_, err := client.CheckArtifact(context.Background(), "x", "../etc", "key", 24)
	if !errors.Is(err, ErrNetwork) {
		t.Fatalf("err = %v, want network error", err)
	}
}

func TestVirusTotalStatusErrors(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   error
	}{
		{http.StatusTooManyRequests, ErrRateLimit},
		{http.StatusUnauthorized, ErrAuth},
		{http.StatusBadGateway, ErrNetwork},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
			}))
			defer server.Close()
			store := openTestStore(t)
			client := &VirusTotalClient{Store: store, HTTPClient: server.Client(), BaseURL: server.URL}
			_, err := client.CheckArtifact(context.Background(), "http://example.com", "urls", "key", 24)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestGathererFormatsCacheHitsAndSkips(t *testing.T) {
	store := openTestStore(t)
	if err := store.SetIntelCache("203.0.113.7", "ip", map[string]any{"abuseConfidenceScore": 87}); err != nil {
		t.Fatal(err)
	}
	urlValue := "https://example.com/check"
	if err := store.SetIntelCache(VTKey("urls", urlValue), "urls", map[string]any{
		"attributes": map[string]any{"last_analysis_stats": map[string]any{"malicious": 3}},
	}); err != nil {
		t.Fatal(err)
	}

	gatherer := &Gatherer{
		Store:         store,
		AbuseTTLHours: 48,
		VTTTLHours:    24,
		AbuseClient:   NewAbuseIPDBClient(store),
		VTClient:      NewVirusTotalClient(store),
	}
	contextText := gatherer.Gather(context.Background(), []string{
		"ip 203.0.113.7 and 198.51.100.4, url " + urlValue + " and http://miss.example/x",
	})
	expected := []string{
		"[Intel: AbuseIPDB] IP 198.51.100.4 — SKIPPED (no API key)",
		"[Intel: AbuseIPDB] IP 203.0.113.7 — score 87",
		"[Intel: VirusTotal] URL http://miss.example/x — SKIPPED (no API key)",
		"[Intel: VirusTotal] URL https://example.com/check — 3 malicious reports",
	}
	for _, line := range expected {
		if !strings.Contains(contextText, line) {
			t.Errorf("missing %q in:\n%s", line, contextText)
		}
	}
}

func TestGathererEmptyContext(t *testing.T) {
	store := openTestStore(t)
	gatherer := NewGatherer(store, config.Defaults())
	if got := gatherer.Gather(context.Background(), []string{"no indicators here"}); got != "No threat intelligence data available." {
		t.Fatalf("got %q", got)
	}
}

func TestGathererCallsLiveClientsAndReportsRateLimit(t *testing.T) {
	abuseServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"data":{"abuseConfidenceScore":42}}`)
	}))
	defer abuseServer.Close()
	vtServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer vtServer.Close()

	store := openTestStore(t)
	gatherer := &Gatherer{
		Store:            store,
		AbuseAPIKey:      "abuse-key",
		VirusTotalAPIKey: "vt-key",
		AbuseTTLHours:    48,
		VTTTLHours:       24,
		AbuseClient:      &AbuseIPDBClient{Store: store, HTTPClient: abuseServer.Client(), BaseURL: abuseServer.URL},
		VTClient:         &VirusTotalClient{Store: store, HTTPClient: vtServer.Client(), BaseURL: vtServer.URL},
	}
	contextText := gatherer.Gather(context.Background(), []string{"203.0.113.1 https://example.org/a"})
	if !strings.Contains(contextText, "score 42") {
		t.Errorf("missing live score: %s", contextText)
	}
	if !strings.Contains(contextText, "RATE_LIMITED") {
		t.Errorf("missing rate limit: %s", contextText)
	}
}
