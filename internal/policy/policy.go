package policy

import (
	"net"
	"regexp"
	"sort"
	"strings"
)

const (
	MaxFileSize = 500 * 1024
	MinFileSize = 15
)

var riskyCalls = map[string]struct{}{
	"os/exec.Command":                {},
	"os/exec.CommandContext":         {},
	"syscall.Exec":                   {},
	"os.StartProcess":                {},
	"os.RemoveAll":                   {},
	"net/http.Get":                   {},
	"net/http.Post":                  {},
	"net/http.PostForm":              {},
	"net/http.Head":                  {},
	"net/http.NewRequest":            {},
	"net/http.NewRequestWithContext": {},
	"net.Dial":                       {},
	"net.DialTimeout":                {},
	"plugin.Open":                    {},
	"text/template.HTML":             {},
	"text/template.HTMLAttr":         {},
	"text/template.JS":               {},
	"text/template.JSStr":            {},
	"text/template.URL":              {},
	"crypto/md5.New":                 {},
	"crypto/sha1.New":                {},
}

var validSeverities = map[string]struct{}{
	"CRITICAL": {},
	"HIGH":     {},
	"MEDIUM":   {},
	"LOW":      {},
}

var (
	riskyKeywordRE = regexp.MustCompile(`\b(?:exec\.(?:Command|CommandContext)|syscall\.Exec|os\.StartProcess|os\.RemoveAll|http\.(?:Get|Post|PostForm|Head|NewRequest|NewRequestWithContext)|net\.Dial(?:Timeout)?|plugin\.Open|template\.(?:HTML|HTMLAttr|JS|JSStr|URL)|md5\.New|sha1\.New)\b`)
	ipRE           = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	urlRE          = regexp.MustCompile(`https?://[^\s'"\)]+`)
)

func IsRiskyCall(fullName string) bool {
	_, ok := riskyCalls[fullName]
	return ok
}

func MatchesRiskyKeyword(line string) bool {
	return riskyKeywordRE.MatchString(line)
}

func ValidSeverity(severity string) bool {
	_, ok := validSeverities[strings.ToUpper(severity)]
	return ok
}

// ExtractArtifacts returns unique, sorted IPv4 addresses and HTTP(S) URLs.
func ExtractArtifacts(text string) ([]string, []string) {
	ipSet := make(map[string]struct{})
	for _, match := range ipRE.FindAllString(text, -1) {
		if parsed := net.ParseIP(match); parsed != nil && parsed.To4() != nil {
			ipSet[match] = struct{}{}
		}
	}

	urlSet := make(map[string]struct{})
	for _, match := range urlRE.FindAllString(text, -1) {
		cleaned := strings.TrimRight(match, ".,;:]}")
		if cleaned != "" {
			urlSet[cleaned] = struct{}{}
		}
	}

	return sortedKeys(ipSet), sortedKeys(urlSet)
}

func sortedKeys(values map[string]struct{}) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}
