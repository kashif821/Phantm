package policy

import (
	"reflect"
	"testing"
)

func TestIsRiskyCall(t *testing.T) {
	if !IsRiskyCall("os/exec.Command") {
		t.Fatal("os/exec.Command should be risky")
	}
	if IsRiskyCall("fmt.Println") {
		t.Fatal("fmt.Println should not be risky")
	}
}

func TestExtractArtifacts(t *testing.T) {
	text := "fetch http://example.com/a. and https://example.org/x; ip 203.0.113.7 203.0.113.7 invalid 999.1.1.1"
	ips, urls := ExtractArtifacts(text)
	if !reflect.DeepEqual(ips, []string{"203.0.113.7"}) {
		t.Fatalf("ips = %v", ips)
	}
	wantURLs := []string{"http://example.com/a", "https://example.org/x"}
	if !reflect.DeepEqual(urls, wantURLs) {
		t.Fatalf("urls = %v, want %v", urls, wantURLs)
	}
}

func TestValidSeverityAndKeyword(t *testing.T) {
	if !ValidSeverity("high") || ValidSeverity("urgent") {
		t.Fatal("severity validation mismatch")
	}
	if !MatchesRiskyKeyword(`exec.Command("sh", "-c", cmd)`) {
		t.Fatal("expected risky keyword match")
	}
	if MatchesRiskyKeyword(`fmt.Println("safe")`) {
		t.Fatal("unexpected risky keyword match")
	}
}
