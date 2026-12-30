package scan

import (
	"strings"

	"github.com/odvcencio/gotreesitter"
)

func (x *tsExtractor) extractJava(root *gotreesitter.Node) {
	x.walk(root, func(n *gotreesitter.Node) bool {
		switch x.nodeType(n) {
		case "method_invocation":
			nameNode := x.field(n, "name")
			if nameNode == nil {
				return true
			}
			method := strings.TrimSpace(x.text(nameNode))
			if method == "" {
				return true
			}
			object := x.field(n, "object")
			names := x.javaCallCandidates(object, method)
			if len(names) == 0 {
				return true
			}
			if x.matchCandidates(names, n) {
				var suppress *gotreesitter.Node
				if object != nil && x.nodeType(object) == "object_creation_expression" {
					suppress = object
				}
				x.emitMatchedNodeWithSuppress(n, suppress)
			}
		case "object_creation_expression":
			typeNode := x.field(n, "type")
			if typeNode == nil {
				return true
			}
			raw := javaTypeText(x.text(typeNode))
			if raw == "" {
				return true
			}
			resolved := x.resolveJavaType(raw)
			names := appendUnique(nil, resolved+".<init>", raw+".<init>", resolved, raw)
			if x.matchCandidates(names, n) {
				x.emitMatchedNode(n)
			}
		}
		return true
	})
}

func (x *tsExtractor) javaCallCandidates(object *gotreesitter.Node, method string) []string {
	var names []string
	if object != nil {
		base := x.javaExprPath(object)
		if base != "" {
			names = appendUnique(names, base+"."+method)
		}
		// Keep the simple/raw form as a fallback when imports expand a type.
		if x.nodeType(object) == "identifier" {
			raw := strings.TrimSpace(x.text(object))
			if typ, ok := x.info.variables[raw]; ok {
				names = appendUnique(names, typ+"."+method)
			} else if raw != "" {
				names = appendUnique(names, raw+"."+method)
			}
		}
		return names
	}
	if binding, ok := x.info.aliases[method]; ok && binding.symbol {
		names = appendUnique(names, binding.target)
	}
	for _, staticType := range x.info.staticWildcards {
		names = appendUnique(names, staticType+"."+method)
	}
	names = appendUnique(names, method)
	return names
}

func (x *tsExtractor) javaExprPath(n *gotreesitter.Node) string {
	if x == nil || n == nil {
		return ""
	}
	switch x.nodeType(n) {
	case "identifier":
		name := strings.TrimSpace(x.text(n))
		if typ, ok := x.info.variables[name]; ok {
			return x.resolveJavaType(typ)
		}
		return x.resolveJavaType(name)
	case "field_access":
		object := x.field(n, "object")
		field := x.field(n, "field")
		if object == nil || field == nil {
			return ""
		}
		base := x.javaExprPath(object)
		if base == "" {
			return ""
		}
		return base + "." + strings.TrimSpace(x.text(field))
	case "method_invocation":
		return x.javaInvocationPath(n)
	case "object_creation_expression":
		typeNode := x.field(n, "type")
		if typeNode == nil {
			return ""
		}
		return x.resolveJavaType(javaTypeText(x.text(typeNode)))
	case "parenthesized_expression":
		for _, child := range namedChildren(n) {
			return x.javaExprPath(child)
		}
	case "cast_expression":
		if value := x.field(n, "value"); value != nil {
			return x.javaExprPath(value)
		}
	case "this":
		if x.info.currentType != "" {
			return x.resolveJavaType(x.info.currentType)
		}
		return "this"
	case "super":
		return "super"
	}
	return ""
}

func (x *tsExtractor) javaInvocationPath(n *gotreesitter.Node) string {
	nameNode := x.field(n, "name")
	if nameNode == nil {
		return ""
	}
	method := strings.TrimSpace(x.text(nameNode))
	if method == "" {
		return ""
	}
	object := x.field(n, "object")
	if object != nil {
		base := x.javaExprPath(object)
		if base == "" {
			return method
		}
		return base + "." + method
	}
	if binding, ok := x.info.aliases[method]; ok && binding.symbol {
		return binding.target
	}
	if len(x.info.staticWildcards) > 0 {
		return x.info.staticWildcards[0] + "." + method
	}
	return method
}

func (x *tsExtractor) resolveJavaType(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	if binding, ok := x.info.aliases[name]; ok {
		if binding.target != "" {
			return binding.target
		}
	}
	return name
}
