package scan

import (
	"context"
	"strings"
	"testing"

	"github.com/kashif821/phantm/internal/config"
	"github.com/kashif821/phantm/internal/ui"
)

func TestPromptChunksDeduplicateSnippets(t *testing.T) {
	blocks := []Block{
		{Line: 3, Enclosing: "run", Snippet: "os.system(cmd)"},
		{Line: 7, Enclosing: "other", Snippet: "  os.system(cmd)  "},
		{Line: 9, Enclosing: "run", Snippet: "eval(cmd)"},
	}
	chunks := buildPromptChunks("ctx", blocks, "app.py", 1000)
	if len(chunks) != 1 {
		t.Fatalf("chunks = %d, want 1", len(chunks))
	}
	if len(chunks[0].blocks) != 2 {
		t.Fatalf("chunk blocks = %+v, want 2 unique blocks", chunks[0].blocks)
	}
	prompt := chunks[0].prompt
	if strings.Count(prompt, "os.system(cmd)") != 1 || !strings.Contains(prompt, "eval(cmd)") {
		t.Fatalf("unexpected prompt:\n%s", prompt)
	}
	if chunks[0].blocks[0].Line != 3 {
		t.Fatalf("dedupe should preserve first occurrence: %+v", chunks[0].blocks)
	}
}

func TestPromptChunksRespectTokenBudget(t *testing.T) {
	blocks := make([]Block, 0, 5)
	for i := 0; i < 5; i++ {
		blocks = append(blocks, Block{
			Line:      i + 1,
			Enclosing: "run",
			Snippet:   "sink" + string(rune('A'+i)) + "(" + strings.Repeat("x", 120) + ")",
		})
	}
	chunks := buildPromptChunks("ctx", blocks, "app.py", 80)
	if len(chunks) < 2 {
		t.Fatalf("chunks = %d, want splitting under token budget", len(chunks))
	}
	total := 0
	for i, chunk := range chunks {
		total += len(chunk.blocks)
		if len(chunk.blocks) == 0 {
			t.Fatalf("empty chunk %d", i)
		}
		for _, block := range chunk.blocks {
			if !strings.Contains(chunk.prompt, block.Snippet) {
				t.Errorf("chunk %d missing snippet", i)
			}
		}
	}
	if total != len(blocks) {
		t.Fatalf("blocks across chunks = %d, want %d", total, len(blocks))
	}
}

func TestPromptCacheKeyIncludesModelAndSnippets(t *testing.T) {
	blocks := []Block{{Snippet: "os.system(cmd)"}}
	if promptCacheKey("model-a", blocks) != promptCacheKey("model-a", []Block{{Snippet: " os.system(cmd) "}}) {
		t.Fatal("normalized identical snippets should share cache key")
	}
	if promptCacheKey("model-a", blocks) == promptCacheKey("model-b", blocks) {
		t.Fatal("different models must not share cache key")
	}
	if promptCacheKey("model-a", blocks) == promptCacheKey("model-a", []Block{{Snippet: "eval(cmd)"}}) {
		t.Fatal("different snippets must not share cache key")
	}
}

func TestSystemPromptRequestsEvidenceAndLanguageSpecificFixes(t *testing.T) {
	for _, expected := range []string{"untrusted data", "evidence", "detected language"} {
		if !strings.Contains(strings.ToLower(systemPrompt), expected) {
			t.Errorf("systemPrompt missing %q", expected)
		}
	}
}

func TestRunDeduplicatesAndSplitsPromptsByTokenBudget(t *testing.T) {
	workspace, store, out := setupScanTest(t)
	var source strings.Builder
	source.WriteString("package app\n\nimport \"os/exec\"\n\n")
	for i := 0; i < 6; i++ {
		source.WriteString("func run")
		source.WriteByte(byte('A' + i))
		source.WriteString("(cmd string) {\n\texec.Command(\"sh\", \"-c\", cmd + \"")
		source.WriteString(strings.Repeat(string(rune('x'+i)), 120))
		source.WriteString("\")\n}\n\n")
	}
	writeFile(t, workspace, "app.go", source.String())

	completer := &stubCompleter{respond: func(_, _, _ string) (string, error) {
		return `[]`, nil
	}}
	result, err := Run(context.Background(), Options{
		Target: "app.go", WorkDir: workspace, Store: store,
		Settings: config.Defaults(), LLM: completer, Out: ui.New(out, out),
		PromptTokenBudget: 100,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if completer.Calls() < 2 || result.PromptChunks != completer.Calls() {
		t.Fatalf("calls=%d prompt chunks=%d, want budgeted multiple chunks", completer.Calls(), result.PromptChunks)
	}
}

func TestRunCachesLLMResponsesBySnippetAndModel(t *testing.T) {
	workspace, store, out := setupScanTest(t)
	writeFile(t, workspace, "app.go", riskySource(""))
	completer := &stubCompleter{respond: func(_, _, _ string) (string, error) {
		return `[{"severity":"HIGH","type":"command injection","description":"unsafe","line":10,"confidence":"high"}]`, nil
	}}
	opts := Options{
		Target: ".", WorkDir: workspace, Store: store,
		Settings: config.Defaults(), LLM: completer, Out: ui.New(out, out),
		CacheResponses: true,
	}
	first, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatalf("first Run: %v", err)
	}
	if first.LLMCacheHits != 0 || completer.Calls() != 1 || len(first.Findings) != 1 {
		t.Fatalf("first result=%+v calls=%d", first, completer.Calls())
	}
	second, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if second.LLMCacheHits != 1 || completer.Calls() != 1 || len(second.Findings) != 1 || second.Findings[0].File != "app.go" {
		t.Fatalf("second result=%+v calls=%d", second, completer.Calls())
	}
}
