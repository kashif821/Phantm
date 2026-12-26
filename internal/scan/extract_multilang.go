package scan

import (
	"sort"
	"strconv"
	"strings"

	"github.com/kashif821/phantm/internal/policy"
)

type indexedBlock struct {
	start int
	block Block
}

func extractNonGoBlocks(filePath string, source []byte, language policy.LanguageInfo) []Block {
	masked := maskSource(source, maskConfigFor(language.ID), false)
	imports := extractImports(language.ID, source, masked)
	lineStarts := computeLineStarts(source)
	resolver := newEnclosingResolver(language.ID, masked, lineStarts)

	indexed := findRiskyCalls(filePath, language.ID, source, masked, lineStarts, imports, resolver)
	for _, pattern := range policy.ExtraPatternsFor(language.ID) {
		for _, loc := range pattern.FindAllIndex(masked, -1) {
			if len(loc) != 2 || loc[0] < 0 || loc[0] >= len(source) {
				continue
			}
			block := extraPatternBlock(filePath, source, lineStarts, resolver, loc[0], loc[1])
			indexed = append(indexed, indexedBlock{start: loc[0], block: block})
		}
	}

	sort.SliceStable(indexed, func(i, j int) bool {
		return indexed[i].start < indexed[j].start
	})
	blocks := make([]Block, 0, len(indexed))
	seen := make(map[string]struct{}, len(indexed))
	for _, item := range indexed {
		key := strconv.Itoa(item.start) + ":" + item.block.Snippet
		if _, duplicate := seen[key]; duplicate {
			continue
		}
		seen[key] = struct{}{}
		blocks = append(blocks, item.block)
	}
	return blocks
}

func findRiskyCalls(filePath, language string, source, masked []byte, lineStarts []int, imports importInfo, resolver *enclosingResolver) []indexedBlock {
	var blocks []indexedBlock
	for i := 0; i < len(masked); {
		if !isIdentifierStart(masked[i]) {
			i++
			continue
		}
		start := i
		for i < len(masked) && isIdentifierPart(masked[i]) {
			i++
		}
		end := i
		open := end
		for open < len(masked) && isSpaceByte(masked[open]) {
			open++
		}
		if open >= len(masked) || masked[open] != '(' {
			continue
		}
		if isDeclarationCandidate(masked, start) {
			continue
		}
		rawName, callStart := callNameAt(masked, start, end)
		name := resolveImportAlias(language, rawName, callStart, imports)
		if !policy.IsRiskyCallFor(language, name) {
			continue
		}
		snippetStart := callStart
		switch language {
		case "javascript", "typescript", "java", "csharp", "php":
			snippetStart = leadingNewStart(masked, callStart)
		}
		closePos := matchingDelimiterForward(masked, open, '(', ')')
		callEnd := closePos + 1
		if closePos < 0 {
			callEnd = lineEndOffset(source, open)
		}
		if callEnd <= snippetStart {
			callEnd = end
		}
		line := lineNumberAt(lineStarts, snippetStart)
		endLine := lineNumberAt(lineStarts, callEnd-1)
		blocks = append(blocks, indexedBlock{
			start: snippetStart,
			block: Block{
				File:      filePath,
				Line:      line,
				Snippet:   truncateRunes(string(source[snippetStart:callEnd]), maxSnippetRunes),
				Enclosing: resolver.Name(snippetStart),
				StartLine: line,
				EndLine:   endLine,
			},
		})
	}
	return blocks
}

var declarationKeywords = map[string]struct{}{
	"function": {},
	"def":      {},
	"func":     {},
	"fn":       {},
	"sub":      {},
	"proc":     {},
	"macro":    {},
}

func isDeclarationCandidate(masked []byte, start int) bool {
	_, skip := declarationKeywords[previousWordBefore(masked, start)]
	return skip
}

func callNameAt(code []byte, idStart, idEnd int) (string, int) {
	segments := []string{string(code[idStart:idEnd])}
	start := idStart
	for {
		p := start - 1
		for p >= 0 && isSpaceByte(code[p]) {
			p--
		}
		sepStart := -1
		if p >= 0 {
			switch {
			case code[p] == '.':
				sepStart = p
			case p >= 1 && code[p-1] == ':' && code[p] == ':':
				sepStart = p - 1
			case p >= 1 && code[p-1] == '-' && code[p] == '>':
				sepStart = p - 1
			case code[p] == '\\':
				sepStart = p
			}
		}
		if sepStart < 0 {
			break
		}
		q := sepStart - 1
		for q >= 0 && isSpaceByte(code[q]) {
			q--
		}
		if q < 0 {
			break
		}
		var segStart int
		if isIdentifierPart(code[q]) {
			s := q
			for s >= 0 && isIdentifierPart(code[s]) {
				s--
			}
			segStart = s + 1
			segments = append([]string{string(code[segStart : q+1])}, segments...)
		} else if code[q] == ')' {
			open := matchingDelimiterBackward(code, q, '(', ')')
			if open < 0 {
				break
			}
			r := open - 1
			for r >= 0 && isSpaceByte(code[r]) {
				r--
			}
			if r < 0 || !isIdentifierPart(code[r]) {
				break
			}
			s := r
			for s >= 0 && isIdentifierPart(code[s]) {
				s--
			}
			segStart = s + 1
			segments = append([]string{string(code[segStart : r+1])}, segments...)
		} else {
			break
		}
		start = segStart
	}
	return strings.Join(segments, "."), start
}

func leadingNewStart(masked []byte, start int) int {
	i := start - 1
	for i >= 0 && isSpaceByte(masked[i]) {
		i--
	}
	wordEnd := i + 1
	for i >= 0 && isIdentifierPart(masked[i]) {
		i--
	}
	wordStart := i + 1
	if wordStart < wordEnd && string(masked[wordStart:wordEnd]) == "new" {
		return wordStart
	}
	return start
}

func extraPatternBlock(filePath string, source []byte, lineStarts []int, resolver *enclosingResolver, start, end int) Block {
	line := lineNumberAt(lineStarts, start)
	endLine := lineNumberAt(lineStarts, end-1)
	lineStart := lineStarts[line-1]
	lineEnd := len(source)
	if line < len(lineStarts) {
		lineEnd = lineStarts[line]
	}
	endLineEnd := len(source)
	if endLine < len(lineStarts) {
		endLineEnd = lineStarts[endLine]
	}
	if endLineEnd < lineEnd {
		endLineEnd = lineEnd
	}
	snippet := strings.TrimSpace(string(source[lineStart:endLineEnd]))
	return Block{
		File:      filePath,
		Line:      line,
		Snippet:   truncateRunes(snippet, maxSnippetRunes),
		Enclosing: resolver.Name(start),
		StartLine: line,
		EndLine:   endLine,
	}
}

func computeLineStarts(source []byte) []int {
	starts := []int{0}
	for i, b := range source {
		if b == '\n' {
			starts = append(starts, i+1)
		}
	}
	return starts
}

func lineNumberAt(lineStarts []int, offset int) int {
	if offset < 0 {
		offset = 0
	}
	index := sort.Search(len(lineStarts), func(i int) bool {
		return lineStarts[i] > offset
	}) - 1
	if index < 0 {
		return 1
	}
	return index + 1
}

func lineEndOffset(source []byte, start int) int {
	for i := start; i < len(source); i++ {
		if source[i] == '\n' {
			return i
		}
	}
	return len(source)
}

func isIdentifierStart(b byte) bool {
	return b == '_' || b == '$' || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b >= 0x80
}

func isIdentifierPart(b byte) bool {
	return isIdentifierStart(b) || (b >= '0' && b <= '9')
}
