package intel

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/kashif821/phantm/internal/storage"
)

const defaultVirusTotalBaseURL = "https://www.virustotal.com/api/v3"

var artifactTypeRE = regexp.MustCompile(`^[a-z_]+$`)

type VirusTotalClient struct {
	Store      *storage.Store
	HTTPClient *http.Client
	BaseURL    string
}

func NewVirusTotalClient(store *storage.Store) *VirusTotalClient {
	return &VirusTotalClient{
		Store:      store,
		HTTPClient: &http.Client{Timeout: defaultIntelTimeout},
		BaseURL:    defaultVirusTotalBaseURL,
	}
}

func VTKey(artifactType, artifact string) string {
	return artifactType + ":" + artifact
}

func (c *VirusTotalClient) CheckArtifact(
	ctx context.Context,
	artifact, artifactType, apiKey string,
	ttlHours int,
) (map[string]any, error) {
	if !artifactTypeRE.MatchString(artifactType) {
		return nil, networkError("invalid VirusTotal artifact type")
	}
	artifactID := VTKey(artifactType, artifact)
	cached, err := c.Store.GetIntelCache(artifactID, ttlHours)
	if err != nil {
		return nil, networkErrorf("read intel cache: %v", err)
	}
	if cached != nil {
		return cached, nil
	}

	base := strings.TrimRight(c.BaseURL, "/")
	rawURL := base + "/" + url.PathEscape(artifactType) + "/" + url.PathEscape(artifact)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, networkErrorf("build VirusTotal request: %v", err)
	}
	req.Header.Set("x-apikey", apiKey)
	req.Header.Set("Accept", "application/json")

	payload, err := c.do(req)
	if err != nil {
		return nil, err
	}
	if err := c.Store.SetIntelCache(artifactID, artifactType, payload); err != nil {
		return nil, networkErrorf("write intel cache: %v", err)
	}
	return payload, nil
}

func (c *VirusTotalClient) do(req *http.Request) (map[string]any, error) {
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultIntelTimeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, networkErrorf("VirusTotal request failed: %v", err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusTooManyRequests:
		return nil, rateLimited("VirusTotal quota exceeded")
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, authFailed("VirusTotal API key invalid")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, networkErrorf("VirusTotal API returned status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxIntelResponseBytes+1))
	if err != nil {
		return nil, networkErrorf("read VirusTotal response: %v", err)
	}
	if len(body) > maxIntelResponseBytes {
		return nil, networkError("VirusTotal response too large")
	}
	var envelope struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, networkErrorf("decode VirusTotal response: %v", err)
	}
	if envelope.Data == nil {
		envelope.Data = map[string]any{}
	}
	return envelope.Data, nil
}
