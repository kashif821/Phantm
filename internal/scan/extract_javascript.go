package scan

import (
	"strings"

	"github.com/odvcencio/gotreesitter"
)

func (x *tsExtractor) extractJS(root *gotreesitter.Node) {
	x.walk(root, func(n *gotreesitter.Node) bool {
		switch x.nodeType(n) {
		case "call_expression":
			fn := x.field(n, "function")
			path := x.jsExprPath(fn)
			if path == "" {
				return true
			}
			if x.matchCandidates([]string{path}, n) {
				var suppress *gotreesitter.Node
				switch x.nodeType(fn) {
				case "new_expression", "call_expression":
					suppress = fn
				}
				x.emitMatchedNodeWithSuppress(n, suppress)
			}
		case "new_expression":
			ctor := x.field(n, "constructor")
			path := x.jsExprPath(ctor)
			if path != "" && x.matchCandidates([]string{path}, n) {
				x.emitMatchedNode(n)
			}
		case "assignment_expression":
			left := x.field(n, "left")
			if left == nil || x.nodeType(left) != "member_expression" {
				return true
			}
			prop := x.field(left, "property")
			if prop == nil {
				return true
			}
			name := strings.TrimSpace(x.text(prop))
			if name != "innerHTML" && name != "outerHTML" {
				return true
			}
			names := appendUnique(nil, x.jsExprPath(left), name)
			if x.matchCandidates(names, n) {
				x.emitMatchedNode(n)
			}
		case "jsx_attribute":
			for _, child := range namedChildren(n) {
				if x.nodeType(child) != "property_identifier" {
					continue
				}
				name := strings.TrimSpace(x.text(child))
				if name == "dangerouslySetInnerHTML" && x.matchCandidates([]string{name}, n) {
					x.emitMatchedNode(n)
				}
				break
			}
		}
		return true
	})
}

func (x *tsExtractor) jsExprPath(n *gotreesitter.Node) string {
	if x == nil || n == nil {
		return ""
	}
	switch x.nodeType(n) {
	case "identifier", "property_identifier", "private_property_identifier":
		name := strings.TrimSpace(x.text(n))
		if binding, ok := x.info.aliases[name]; ok {
			return binding.target
		}
		return name
	case "member_expression":
		object := x.field(n, "object")
		property := x.field(n, "property")
		if object == nil || property == nil {
			return ""
		}
		base := x.jsExprPath(object)
		if base == "" {
			return ""
		}
		return base + "." + strings.TrimSpace(x.text(property))
	case "call_expression":
		module, _ := x.requireCallInfo(n)
		return module
	case "new_expression":
		return x.jsExprPath(x.field(n, "constructor"))
	case "parenthesized_expression":
		for _, child := range namedChildren(n) {
			return x.jsExprPath(child)
		}
	case "import_require_clause":
		module, _ := x.requireCallInfo(n)
		return module
	}
	return ""
}
