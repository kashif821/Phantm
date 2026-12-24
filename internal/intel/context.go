package intel

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/kashif821/phantm/internal/config"
	"github.com/kashif821/phantm/internal/policy"
	"github.com/kashif821/phantm/internal/storage"
)

type Gatherer struct {
	Store            *storage.Store
	AbuseClient      *AbuseIPDBClient
	VTClient         *VirusTotalClient
	AbuseAPIKey      string
	VirusTotalAPIKey string
	AbuseTTLHours    int
	VTTTLHours       int
}

func NewGatherer(store *storage.Store, settings config.Settings) *Gatherer {
	return &Gatherer{
		Store:            store,
		AbuseClient:      NewAbuseIPDBClient(store),
		VTClient:         NewVirusTotalClient(store),
		AbuseAPIKey:      settings.AbuseIPDBAPIKey.Reveal(),
		VirusTotalAPIKey: settings.VirusTotalAPIKey.Reveal(),
		AbuseTTLHours:    settings.CacheAbuseIPDBTTLHours,
		VTTTLHours:       settings.CacheVirusTotalTTLHours,
	}
}

func (g *Gatherer) Gather(ctx context.Context, snippets []string) string {
	ips, urls := policy.ExtractArtifacts(strings.Join(snippets, "\n"))

	var lines []string
	for _, ip := range ips {
		lines = append(lines, g.checkIP(ctx, ip))
	}
	for _, rawURL := range urls {
		lines = append(lines, g.checkURL(ctx, rawURL))
	}
	if len(lines) == 0 {
		return "No threat intelligence data available."
	}
	return strings.Join(lines, "\n")
}

func (g *Gatherer) checkIP(ctx context.Context, ip string) string {
	cached, err := g.Store.GetIntelCache(ip, g.AbuseTTLHours)
	if err != nil {
		return fmt.Sprintf("[Intel: AbuseIPDB] IP %s — ERROR: %v", ip, err)
	}
	if cached != nil {
		return fmt.Sprintf("[Intel: AbuseIPDB] IP %s — score %s", ip, formatValue(cached["abuseConfidenceScore"], "UNKNOWN"))
	}
	if g.AbuseAPIKey == "" {
		return fmt.Sprintf("[Intel: AbuseIPDB] IP %s — SKIPPED (no API key)", ip)
	}

	result, err := g.AbuseClient.CheckIP(ctx, ip, g.AbuseAPIKey, g.AbuseTTLHours)
	if errors.Is(err, ErrRateLimit) {
		return fmt.Sprintf("[Intel: AbuseIPDB] IP %s — RATE_LIMITED", ip)
	}
	if err != nil {
		return fmt.Sprintf("[Intel: AbuseIPDB] IP %s — ERROR: %v", ip, err)
	}
	return fmt.Sprintf("[Intel: AbuseIPDB] IP %s — score %s", ip, formatValue(result["abuseConfidenceScore"], "UNKNOWN"))
}

func (g *Gatherer) checkURL(ctx context.Context, rawURL string) string {
	artifactID := VTKey("urls", rawURL)
	cached, err := g.Store.GetIntelCache(artifactID, g.VTTTLHours)
	if err != nil {
		return fmt.Sprintf("[Intel: VirusTotal] URL %s — ERROR: %v", rawURL, err)
	}
	if cached != nil {
		return fmt.Sprintf("[Intel: VirusTotal] URL %s — %s malicious reports", rawURL, formatValue(maliciousCount(cached), 0))
	}
	if g.VirusTotalAPIKey == "" {
		return fmt.Sprintf("[Intel: VirusTotal] URL %s — SKIPPED (no API key)", rawURL)
	}

	result, err := g.VTClient.CheckArtifact(ctx, rawURL, "urls", g.VirusTotalAPIKey, g.VTTTLHours)
	if errors.Is(err, ErrRateLimit) {
		return fmt.Sprintf("[Intel: VirusTotal] URL %s — RATE_LIMITED", rawURL)
	}
	if err != nil {
		return fmt.Sprintf("[Intel: VirusTotal] URL %s — ERROR: %v", rawURL, err)
	}
	return fmt.Sprintf("[Intel: VirusTotal] URL %s — %s malicious reports", rawURL, formatValue(maliciousCount(result), 0))
}

func maliciousCount(result map[string]any) any {
	attributes, ok := result["attributes"].(map[string]any)
	if !ok {
		return nil
	}
	stats, ok := attributes["last_analysis_stats"].(map[string]any)
	if !ok {
		return nil
	}
	return stats["malicious"]
}

func formatValue(value any, fallback any) string {
	if value == nil {
		value = fallback
	}
	switch typed := value.(type) {
	case float64:
		if typed == math.Trunc(typed) {
			return strconv.FormatInt(int64(typed), 10)
		}
		return strconv.FormatFloat(typed, 'f', -1, 64)
	default:
		return fmt.Sprint(typed)
	}
}
