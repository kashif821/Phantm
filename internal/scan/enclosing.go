package scan

import (
	"bytes"
	"regexp"
)

type sourceRange struct {
	start int
	end   int
	name  string
}

type enclosingResolver struct {
	ranges []sourceRange
}

func newEnclosingResolver(language string, masked []byte, lineStarts []int) *enclosingResolver {
	var ranges []sourceRange
	switch language {
	case "python":
		ranges = lineScopes(masked, lineStarts, pythonDefRE)
	case "ruby":
		ranges = lineScopes(masked, lineStarts, rubyDefRE)
	case "javascript", "typescript":
		ranges = jsFunctionRanges(masked)
	case "java", "csharp":
		ranges = braceDeclarationRanges(masked, javaCsharpDeclRE, javaCsharpKeywords, true)
	case "php":
		ranges = braceDeclarationRanges(masked, phpNamedFunctionRE, nil, false)
		ranges = append(ranges, braceAnonymousRanges(masked, phpAnonymousFunctionRE, "<anonymous>")...)
	}
	return &enclosingResolver{ranges: ranges}
}

func (r *enclosingResolver) Name(offset int) string {
	if r == nil {
		return "<module>"
	}
	bestName := "<module>"
	bestSpan := int(^uint(0) >> 1)
	for _, scope := range r.ranges {
		if offset < scope.start || offset >= scope.end {
			continue
		}
		span := scope.end - scope.start
		if span < bestSpan {
			bestSpan = span
			bestName = scope.name
		}
	}
	return bestName
}

var (
	pythonDefRE = regexp.MustCompile(`^[ \t]*(?:async[ \t]+)?def[ \t]+([A-Za-z_]\w*)[ \t]*\(`)
	rubyDefRE   = regexp.MustCompile(`^[ \t]*def[ \t]+(?:self\.)?([A-Za-z_]\w*[!?=]?)`)
)

func lineScopes(masked []byte, lineStarts []int, defRE *regexp.Regexp) []sourceRange {
	lines := bytes.Split(masked, []byte("\n"))
	var ranges []sourceRange
	for lineIndex, rawLine := range lines {
		if lineIndex >= len(lineStarts) {
			break
		}
		line := bytes.TrimSuffix(rawLine, []byte("\r"))
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		match := defRE.FindSubmatch(line)
		if len(match) < 2 || len(match[1]) == 0 {
			continue
		}
		indent := indentationWidth(line)
		end := len(masked)
		for next := lineIndex + 1; next < len(lines); next++ {
			nextLine := bytes.TrimSuffix(lines[next], []byte("\r"))
			if len(bytes.TrimSpace(nextLine)) == 0 {
				continue
			}
			if indentationWidth(nextLine) <= indent {
				if next < len(lineStarts) {
					end = lineStarts[next]
				}
				break
			}
		}
		ranges = append(ranges, sourceRange{
			start: lineStarts[lineIndex],
			end:   end,
			name:  string(match[1]),
		})
	}
	return ranges
}

func indentationWidth(line []byte) int {
	width := 0
	for _, b := range line {
		switch b {
		case ' ':
			width++
		case '\t':
			width += 4
		default:
			return width
		}
	}
	return width
}

var jsFunctionREs = []*regexp.Regexp{
	regexp.MustCompile(`\b(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\([^;{}]*\)\s*(?::[^;{}]+)?\{`),
	regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?function(?:\s+[A-Za-z_$][\w$]*)?\s*\([^;{}]*\)\s*(?::[^;{}]+)?\{`),
	regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:\([^;{}]*\)|[A-Za-z_$][\w$]*)\s*=>\s*\{`),
	regexp.MustCompile(`(?m)^[ \t]*(?:(?:public|private|protected|static|async|get|set|readonly|override|abstract|declare)\s+)*([A-Za-z_$][\w$]*)\s*\([^;{}]*\)\s*(?::[^;{}]+)?\{`),
}

var jsArrowRE = regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:\([^;{}]*\)|[A-Za-z_$][\w$]*)\s*=>`)

var jsNonFunctions = map[string]struct{}{
	"if": {}, "for": {}, "while": {}, "switch": {}, "catch": {}, "with": {},
	"function": {}, "else": {}, "do": {}, "try": {}, "finally": {}, "return": {},
	"throw": {}, "case": {}, "typeof": {},
}

func jsFunctionRanges(masked []byte) []sourceRange {
	var ranges []sourceRange
	for _, pattern := range jsFunctionREs {
		for _, loc := range pattern.FindAllSubmatchIndex(masked, -1) {
			if len(loc) < 4 {
				continue
			}
			open := loc[1] - 1
			if open < 0 || open >= len(masked) || masked[open] != '{' {
				continue
			}
			name := string(masked[loc[2]:loc[3]])
			if name == "" {
				continue
			}
			if _, skip := jsNonFunctions[name]; skip {
				continue
			}
			end := matchingDelimiterForward(masked, open, '{', '}')
			if end < 0 {
				end = len(masked)
			} else {
				end++
			}
			ranges = append(ranges, sourceRange{start: open, end: end, name: name})
		}
	}
	for _, loc := range jsArrowRE.FindAllSubmatchIndex(masked, -1) {
		if len(loc) < 4 {
			continue
		}
		name := string(masked[loc[2]:loc[3]])
		if name == "" {
			continue
		}
		exprStart := loc[1]
		for exprStart < len(masked) && isSpaceByte(masked[exprStart]) {
			exprStart++
		}
		if exprStart >= len(masked) || masked[exprStart] == '{' {
			continue
		}
		end := expressionEnd(masked, exprStart)
		ranges = append(ranges, sourceRange{start: loc[0], end: end, name: name})
	}
	return ranges
}

var javaCsharpDeclRE = regexp.MustCompile(`(?m)^[ \t]*(?:(?:@[\w.]+(?:\([^)]*\))?|\[[^\]]*\])\s*)*(?:(?:public|private|protected|internal|static|final|abstract|synchronized|native|virtual|override|async|sealed|unsafe|extern|partial|readonly|strictfp|default)\s+)*(?:<[^>{;]+>\s*)?(?:[A-Za-z_][\w.<>\[\],?]*(?:[ \t]+[A-Za-z_][\w.<>\[\],?]*)*[ \t]+)?([A-Za-z_]\w*)[ \t]*\([^;{}]*\)[ \t]*(?:throws[ \t]+[\w., \t]+)?(?:where[ \t]+[^;{}]+)?\{`)

var javaCsharpKeywords = map[string]struct{}{
	"if": {}, "for": {}, "while": {}, "switch": {}, "catch": {}, "using": {},
	"lock": {}, "fixed": {}, "foreach": {}, "checked": {}, "unchecked": {},
	"return": {}, "new": {}, "sizeof": {}, "typeof": {}, "nameof": {},
	"synchronized": {}, "try": {}, "else": {}, "do": {}, "when": {},
}

var phpNamedFunctionRE = regexp.MustCompile(`\bfunction\s+&?\s*([A-Za-z_]\w*)\s*\([^;{}]*\)\s*(?::[^;{}]+)?\{`)
var phpAnonymousFunctionRE = regexp.MustCompile(`\bfunction\s*\([^;{}]*\)\s*(?:use\s*\([^)]*\)\s*)?\{`)

func braceDeclarationRanges(masked []byte, pattern *regexp.Regexp, skip map[string]struct{}, skipNew bool) []sourceRange {
	var ranges []sourceRange
	for _, loc := range pattern.FindAllSubmatchIndex(masked, -1) {
		if len(loc) < 4 {
			continue
		}
		open := loc[1] - 1
		if open < 0 || open >= len(masked) || masked[open] != '{' {
			continue
		}
		name := string(masked[loc[2]:loc[3]])
		if name == "" {
			continue
		}
		if skip != nil {
			if _, blocked := skip[name]; blocked {
				continue
			}
		}
		if skipNew && previousWordBefore(masked, loc[2]) == "new" {
			continue
		}
		end := matchingDelimiterForward(masked, open, '{', '}')
		if end < 0 {
			end = len(masked)
		} else {
			end++
		}
		ranges = append(ranges, sourceRange{start: open, end: end, name: name})
	}
	return ranges
}

func braceAnonymousRanges(masked []byte, pattern *regexp.Regexp, name string) []sourceRange {
	var ranges []sourceRange
	for _, loc := range pattern.FindAllIndex(masked, -1) {
		open := loc[1] - 1
		if open < 0 || open >= len(masked) || masked[open] != '{' {
			continue
		}
		end := matchingDelimiterForward(masked, open, '{', '}')
		if end < 0 {
			end = len(masked)
		} else {
			end++
		}
		ranges = append(ranges, sourceRange{start: open, end: end, name: name})
	}
	return ranges
}

func previousWordBefore(code []byte, offset int) string {
	i := offset - 1
	for i >= 0 && isSpaceByte(code[i]) {
		i--
	}
	end := i + 1
	for i >= 0 && isIdentifierPart(code[i]) {
		i--
	}
	if i+1 >= end {
		return ""
	}
	return string(code[i+1 : end])
}

func expressionEnd(code []byte, start int) int {
	depth := 0
	lineHasContent := false
	for i := start; i < len(code); i++ {
		switch code[i] {
		case '(', '[', '{':
			depth++
			lineHasContent = true
		case ')', ']', '}':
			if depth == 0 {
				return i
			}
			depth--
			lineHasContent = true
		case ';':
			if depth == 0 {
				return i
			}
		case '\n':
			if depth == 0 && lineHasContent {
				return i
			}
		default:
			if !isSpaceByte(code[i]) {
				lineHasContent = true
			}
		}
	}
	return len(code)
}

func isSpaceByte(b byte) bool {
	switch b {
	case ' ', '\t', '\r', '\n':
		return true
	default:
		return false
	}
}

func matchingDelimiterForward(code []byte, open int, openCh, closeCh byte) int {
	if open < 0 || open >= len(code) || code[open] != openCh {
		return -1
	}
	depth := 0
	for i := open; i < len(code); i++ {
		switch code[i] {
		case openCh:
			depth++
		case closeCh:
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func matchingDelimiterBackward(code []byte, closePos int, openCh, closeCh byte) int {
	if closePos < 0 || closePos >= len(code) || code[closePos] != closeCh {
		return -1
	}
	depth := 0
	for i := closePos; i >= 0; i-- {
		switch code[i] {
		case closeCh:
			depth++
		case openCh:
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}
