package scan

import (
	"strings"

	"github.com/odvcencio/gotreesitter"

	"github.com/kashif821/phantm/internal/policy"
)

type indexedBlock struct {
	start int
	block Block
}

func extractNonGoBlocks(filePath string, source []byte, language policy.LanguageInfo) []Block {
	return extractNonGoBlocksWithRules(filePath, source, language, nil)
}

func extractNonGoBlocksWithRules(filePath string, source []byte, language policy.LanguageInfo, rules *policy.RuleBook) []Block {
	x := newTSBlockExtractor(filePath, source, language, rules)
	if x == nil || x.lang == nil {
		return nil
	}
	parser := gotreesitter.NewParser(x.lang)
	tree, err := parser.Parse(source)
	if err != nil || tree == nil {
		return nil
	}
	defer tree.Release()
	root := tree.RootNode()
	if root == nil {
		return nil
	}
	x.info = newLanguageInfo()
	x.preprocess(root)
	switch x.langID {
	case "javascript", "typescript":
		x.extractJS(root)
	case "python":
		x.extractPython(root)
	case "java":
		x.extractJava(root)
	case "ruby":
		x.extractRuby(root)
	case "php":
		x.extractPHP(root)
	case "csharp":
		x.extractCSharp(root)
	}
	return x.finish()
}

func (x *tsExtractor) walk(n *gotreesitter.Node, visit func(*gotreesitter.Node) bool) {
	if n == nil || x.inSkipRange(n) {
		return
	}
	if !visit(n) {
		return
	}
	if x.inSkipRange(n) {
		return
	}
	for i := 0; i < n.NamedChildCount(); i++ {
		child := n.NamedChild(i)
		if child != nil {
			x.walk(child, visit)
		}
	}
}

func appendUnique(values []string, additions ...string) []string {
	for _, addition := range additions {
		addition = strings.TrimSpace(addition)
		if addition == "" {
			continue
		}
		duplicate := false
		for _, existing := range values {
			if existing == addition {
				duplicate = true
				break
			}
		}
		if !duplicate {
			values = append(values, addition)
		}
	}
	return values
}
