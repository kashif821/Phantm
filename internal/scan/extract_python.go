package scan

import (
	"strings"

	"github.com/odvcencio/gotreesitter"
)

func (x *tsExtractor) extractPython(root *gotreesitter.Node) {
	x.walk(root, func(n *gotreesitter.Node) bool {
		if x.nodeType(n) != "call" {
			return true
		}
		fn := x.field(n, "function")
		path := x.pythonExprPath(fn)
		if path != "" && x.matchCandidates([]string{path}, n) {
			x.emitMatchedNode(n)
		}
		return true
	})
}

func (x *tsExtractor) pythonExprPath(n *gotreesitter.Node) string {
	if x == nil || n == nil {
		return ""
	}
	switch x.nodeType(n) {
	case "identifier":
		name := strings.TrimSpace(x.text(n))
		if binding, ok := x.info.aliases[name]; ok {
			return binding.target
		}
		return name
	case "attribute":
		object := x.field(n, "object")
		attribute := x.field(n, "attribute")
		if object == nil || attribute == nil {
			return ""
		}
		base := x.pythonExprPath(object)
		if base == "" {
			return ""
		}
		return base + "." + strings.TrimSpace(x.text(attribute))
	case "parenthesized_expression":
		for _, child := range namedChildren(n) {
			return x.pythonExprPath(child)
		}
	}
	return ""
}
