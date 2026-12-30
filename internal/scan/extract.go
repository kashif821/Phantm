package scan

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/kashif821/phantm/internal/policy"
)

const maxSnippetRunes = 300

type Block struct {
	File      string `json:"file"`
	Line      int    `json:"line"`
	Snippet   string `json:"snippet"`
	Enclosing string `json:"enclosing"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
}

func ExtractRiskyBlocks(filePath string) []Block {
	blocks, _ := ExtractRiskyBlocksChecked(filePath)
	return blocks
}

func ExtractRiskyBlocksChecked(filePath string) ([]Block, error) {
	return ExtractRiskyBlocksCheckedWithRules(filePath, nil)
}

// ExtractRiskyBlocksCheckedWithRules extracts risky blocks using the supplied
// rule book. A nil rule book uses the built-in rules.
func ExtractRiskyBlocksCheckedWithRules(filePath string, rules *policy.RuleBook) ([]Block, error) {
	info, err := os.Lstat(filePath)
	if err != nil {
		return nil, fmt.Errorf("inspect file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", ErrSymlinkTarget, filePath)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file: %s", filePath)
	}
	source, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("read source: %w", err)
	}
	if language, ok := policy.LanguageForPath(filePath); ok && language.ID != "go" {
		return extractNonGoBlocksWithRules(filePath, source, language, rules), nil
	}
	return extractGoBlocksWithRules(filePath, source, rules), nil
}

func extractGoBlocks(filePath string, source []byte) []Block {
	return extractGoBlocksWithRules(filePath, source, nil)
}

func extractGoBlocksWithRules(filePath string, source []byte, rules *policy.RuleBook) []Block {
	fset := token.NewFileSet()
	tree, err := parser.ParseFile(fset, filePath, source, parser.SkipObjectResolution)
	if err != nil {
		return fallbackBlocks(string(source), filePath)
	}

	aliases := importAliases(tree)
	var blocks []Block
	ast.Inspect(tree, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		fullName := resolveCallName(call.Fun, aliases)
		start := fset.Position(call.Pos())
		end := fset.Position(call.End())
		snippet := ""
		if start.Offset >= 0 && end.Offset >= start.Offset && end.Offset <= len(source) {
			snippet = string(source[start.Offset:end.Offset])
		}
		if !matchGoCall(rules, fullName, selectorChain(call.Fun), snippet) {
			return true
		}
		blocks = append(blocks, Block{
			File:      filePath,
			Line:      start.Line,
			Snippet:   truncateRunes(snippet, maxSnippetRunes),
			Enclosing: enclosingName(tree, call),
			StartLine: start.Line,
			EndLine:   end.Line,
		})
		return true
	})
	return blocks
}

func matchGoCall(rules *policy.RuleBook, fullName string, chain []string, snippet string) bool {
	if rules == nil {
		return policy.IsRiskyCall(fullName)
	}
	if matched, _ := rules.MatchCall("go", fullName, snippet, true); matched {
		return true
	}
	if raw := strings.Join(chain, "."); raw != "" && raw != fullName {
		if matched, _ := rules.MatchCall("go", raw, snippet, true); matched {
			return true
		}
	}
	return false
}

func importAliases(file *ast.File) map[string]string {
	aliases := make(map[string]string)
	for _, spec := range file.Imports {
		importPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		alias := path.Base(importPath)
		if spec.Name != nil {
			alias = spec.Name.Name
		}
		if alias == "_" || alias == "." || alias == "" {
			continue
		}
		aliases[alias] = importPath
	}
	return aliases
}

func resolveCallName(expr ast.Expr, aliases map[string]string) string {
	parts := selectorChain(expr)
	if len(parts) == 0 {
		return ""
	}
	if importPath, ok := aliases[parts[0]]; ok {
		parts[0] = importPath
	}
	return strings.Join(parts, ".")
}

func selectorChain(expr ast.Expr) []string {
	switch node := expr.(type) {
	case *ast.Ident:
		return []string{node.Name}
	case *ast.SelectorExpr:
		prefix := selectorChain(node.X)
		if len(prefix) == 0 {
			return []string{node.Sel.Name}
		}
		return append(prefix, node.Sel.Name)
	default:
		return nil
	}
}

func enclosingName(tree *ast.File, call *ast.CallExpr) string {
	bestName := "<module>"
	var bestSize token.Pos = -1
	ast.Inspect(tree, func(node ast.Node) bool {
		decl, ok := node.(*ast.FuncDecl)
		if !ok || decl.Body == nil {
			return true
		}
		if call.Pos() < decl.Pos() || call.End() > decl.End() {
			return true
		}
		if size := decl.End() - decl.Pos(); bestSize < 0 || size < bestSize {
			bestSize = size
			bestName = decl.Name.Name
			if recv := receiverName(decl.Recv); recv != "" {
				bestName = recv + "." + decl.Name.Name
			}
		}
		return true
	})
	return bestName
}

func receiverName(fields *ast.FieldList) string {
	if fields == nil || len(fields.List) == 0 {
		return ""
	}
	return expressionName(fields.List[0].Type)
}

func expressionName(expr ast.Expr) string {
	switch node := expr.(type) {
	case *ast.Ident:
		return node.Name
	case *ast.StarExpr:
		return expressionName(node.X)
	case *ast.IndexExpr:
		return expressionName(node.X)
	case *ast.IndexListExpr:
		return expressionName(node.X)
	default:
		return ""
	}
}

func fallbackBlocks(source, filePath string) []Block {
	var blocks []Block
	for i, line := range strings.Split(source, "\n") {
		if !policy.MatchesRiskyKeyword(line) {
			continue
		}
		snippet := truncateRunes(strings.TrimSpace(line), 200)
		blocks = append(blocks, Block{
			File:      filePath,
			Line:      i + 1,
			Snippet:   snippet,
			Enclosing: "<fallback>",
			StartLine: i + 1,
			EndLine:   i + 1,
		})
	}
	return blocks
}

func truncateRunes(value string, max int) string {
	runes := []rune(value)
	if len(runes) <= max {
		return value
	}
	return string(runes[:max]) + "..."
}

func relativePath(base, filePath string) string {
	rel, err := filepath.Rel(base, filePath)
	if err != nil {
		return filePath
	}
	return rel
}
