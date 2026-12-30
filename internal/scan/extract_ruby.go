package scan

import (
	"strings"

	"github.com/odvcencio/gotreesitter"
)

func (x *tsExtractor) extractRuby(root *gotreesitter.Node) {
	x.walk(root, func(n *gotreesitter.Node) bool {
		switch x.nodeType(n) {
		case "subshell":
			if x.matchName("`", n) {
				x.emitMatchedNode(n)
			}
		case "call":
			method := x.field(n, "method")
			if method == nil {
				return true
			}
			methodName := strings.TrimSpace(x.text(method))
			if methodName == "" {
				return true
			}
			path := methodName
			if receiver := x.field(n, "receiver"); receiver != nil {
				if base := x.rubyExprPath(receiver); base != "" {
					path = base + "." + methodName
				}
			}
			if x.matchCandidates([]string{path}, n) {
				x.emitMatchedNode(n)
			}
		}
		return true
	})
}

func (x *tsExtractor) rubyExprPath(n *gotreesitter.Node) string {
	if x == nil || n == nil {
		return ""
	}
	switch x.nodeType(n) {
	case "identifier", "constant", "instance_variable", "class_variable", "global_variable":
		return strings.TrimSpace(x.text(n))
	case "scope_resolution":
		scope := x.field(n, "scope")
		name := x.field(n, "name")
		if scope == nil || name == nil {
			return strings.TrimSpace(x.text(n))
		}
		base := x.rubyExprPath(scope)
		if base == "" {
			return strings.TrimSpace(x.text(n))
		}
		return base + "::" + strings.TrimSpace(x.text(name))
	case "call":
		method := x.field(n, "method")
		if method == nil {
			return ""
		}
		path := strings.TrimSpace(x.text(method))
		if receiver := x.field(n, "receiver"); receiver != nil {
			if base := x.rubyExprPath(receiver); base != "" {
				path = base + "." + path
			}
		}
		return path
	case "parenthesized_statements":
		for _, child := range namedChildren(n) {
			return x.rubyExprPath(child)
		}
	}
	return ""
}
