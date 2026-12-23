package intel

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/kashif821/phantm/internal/storage"
)

const (
	defaultAbuseIPDBBaseURL = "https://api.abuseipdb.com/api/v2/check"
	defaultIntelTimeout     = 30 * time.Second
	maxIntelResponseBytes   = 2 << 20
)

type AbuseIPDBClient struct {
	Store      *storage.Store
	HTTPClient *http.Client
	BaseURL    string
}

func NewAbuseIPDBClient(store *storage.Store) *AbuseIPDBClient {
	return &AbuseIPDBClient{
		Store:      store,
		HTTPClient: &http.Client{Timeout: defaultIntelTimeout},
		BaseURL:    defaultAbuseIPDBBaseURL,
	}
}

func (c *AbuseIPDBClient) CheckIP(ctx context.Context, ip, apiKey string, ttlHours int) (map[string]any, error) {
	cached, err := c.Store.GetIntelCache(ip, ttlHours)
	if err != nil {
		return nil, networkErrorf("read intel cache: %v", err)
	}
	if cached != nil {
		return cached, nil
	}

	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return nil, networkErrorf("invalid AbuseIPDB URL: %v", err)
	}
	query := u.Query()
	query.Set("ipAddress", ip)
	query.Set("maxAgeInDays", "90")
	u.RawQuery = query.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, networkErrorf("build AbuseIPDB request: %v", err)
	}
	req.Header.Set("Key", apiKey)
	req.Header.Set("Accept", "application/json")

	payload, err := c.do(req)
	if err != nil {
		return nil, err
	}
	if err := c.Store.SetIntelCache(ip, "ip", payload); err != nil {
		return nil, networkErrorf("write intel cache: %v", err)
	}
	return payload, nil
}

func (c *AbuseIPDBClient) do(req *http.Request) (map[string]any, error) {
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultIntelTimeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, networkErrorf("AbuseIPDB request failed: %v", err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusTooManyRequests:
		return nil, rateLimited("AbuseIPDB daily quota exceeded")
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, authFailed("AbuseIPDB API key invalid")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, networkErrorf("AbuseIPDB API returned status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxIntelResponseBytes+1))
	if err != nil {
		return nil, networkErrorf("read AbuseIPDB response: %v", err)
	}
	if len(body) > maxIntelResponseBytes {
		return nil, networkError("AbuseIPDB response too large")
	}
	var envelope struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, networkErrorf("decode AbuseIPDB response: %v", err)
	}
	if envelope.Data == nil {
		envelope.Data = map[string]any{}
	}
	return envelope.Data, nil
}
