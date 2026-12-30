package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

const (
	defaultPromptTokenBudget = 3000
	approxCharsPerToken      = 4
)

type promptChunk struct {
	blocks []Block
	prompt string
}

// dedupeSnippetBlocks removes duplicate code snippets while preserving the
// first occurrence and source order.
func dedupeSnippetBlocks(blocks []Block) []Block {
	if len(blocks) <= 1 {
		return blocks
	}
	seen := make(map[string]struct{}, len(blocks))
	out := make([]Block, 0, len(blocks))
	for _, block := range blocks {
		key := normalizeSnippet(block.Snippet)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, block)
	}
	return out
}

func normalizeSnippet(snippet string) string {
	return strings.Join(strings.Fields(snippet), " ")
}

func estimatePromptTokens(prompt string) int {
	if len(prompt) == 0 {
		return 0
	}
	tokens := len(prompt) / approxCharsPerToken
	if len(prompt)%approxCharsPerToken != 0 {
		tokens++
	}
	return tokens
}

// buildPromptChunks groups blocks into prompts that fit within tokenBudget.
// A single block that exceeds the budget is still sent alone rather than
// dropped or split mid-snippet.
func buildPromptChunks(threatContext string, blocks []Block, relPath string, tokenBudget int) []promptChunk {
	if tokenBudget <= 0 {
		tokenBudget = defaultPromptTokenBudget
	}
	blocks = dedupeSnippetBlocks(blocks)
	if len(blocks) == 0 {
		return nil
	}
	chunks := make([]promptChunk, 0, 1)
	current := make([]Block, 0, len(blocks))
	flush := func() {
		if len(current) == 0 {
			return
		}
		prompt := buildUserPrompt(threatContext, current, relPath)
		chunks = append(chunks, promptChunk{blocks: append([]Block(nil), current...), prompt: prompt})
		current = current[:0]
	}
	for _, block := range blocks {
		if len(current) > 0 {
			candidate := append(append([]Block(nil), current...), block)
			if estimatePromptTokens(buildUserPrompt(threatContext, candidate, relPath)) > tokenBudget {
				flush()
			}
		}
		current = append(current, block)
	}
	flush()
	return chunks
}

// promptCacheKey hashes the model and normalized snippet contents.
func promptCacheKey(model string, blocks []Block) string {
	hash := sha256.New()
	_, _ = hash.Write([]byte(model))
	for _, block := range blocks {
		_, _ = hash.Write([]byte{0})
		_, _ = hash.Write([]byte(normalizeSnippet(block.Snippet)))
	}
	return hex.EncodeToString(hash.Sum(nil))
}
