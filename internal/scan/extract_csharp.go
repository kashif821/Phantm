package scan

import (
	"strings"

	"github.com/odvcencio/gotreesitter"
)

func (x *tsExtractor) extractCSharp(root *gotreesitter.Node) {
	x.walk(root, func(n *gotreesitter.Node) bool {
		switch x.nodeType(n) {
		case "invocation_expression":
			fn := x.field(n, "function")
			if fn == nil {
				return true
			}
			names := x.csharpInvocationCandidates(fn)
			if len(names) == 0 {
				return true
			}
			if x.matchCandidates(names, n) {
				var suppress *gotreesitter.Node
				if x.nodeType(fn) == "member_access_expression" {
					object := x.field(fn, "expression")
					if object != nil && x.nodeType(object) == "object_creation_expression" {
						suppress = object
					}
				}
				x.emitMatchedNodeWithSuppress(n, suppress)
			}
		case "object_creation_expression":
			typeNode := x.field(n, "type")
			if typeNode == nil {
				return true
			}
			raw := csharpTypeText(x.text(typeNode))
			if raw == "" {
				return true
			}
			resolved := x.resolveCSharpType(raw)
			names := appendUnique(nil, resolved+".<init>", raw+".<init>", resolved, raw)
			if x.matchCandidates(names, n) {
				x.emitMatchedNode(n)
			}
		}
		return true
	})
}

func (x *tsExtractor) csharpInvocationCandidates(fn *gotreesitter.Node) []string {
	if fn == nil {
		return nil
	}
	switch x.nodeType(fn) {
	case "identifier":
		method := strings.TrimSpace(x.text(fn))
		if method == "" {
			return nil
		}
		var names []string
		for _, staticType := range x.info.staticTypes {
			names = appendUnique(names, staticType+"."+method)
		}
		names = appendUnique(names, method)
		return names
	case "member_access_expression":
		path := x.csharpExprPath(fn)
		if path == "" {
			return nil
		}
		var names []string
		if binding, ok := x.info.aliases[firstPathSegment(path)]; ok && binding.target != "" {
			names = appendUnique(names, binding.target+strings.TrimPrefix(path, firstPathSegment(path)))
		}
		names = appendUnique(names, path)
		return names
	case "generic_name":
		name := strings.TrimSpace(x.text(fn))
		return appendUnique(nil, name)
	case "member_binding_expression":
		name := strings.TrimSpace(x.text(fn))
		return appendUnique(nil, name)
	}
	return nil
}

func (x *tsExtractor) csharpExprPath(n *gotreesitter.Node) string {
	if x == nil || n == nil {
		return ""
	}
	switch x.nodeType(n) {
	case "identifier":
		name := strings.TrimSpace(x.text(n))
		if typ, ok := x.info.variables[name]; ok {
			return x.resolveCSharpType(typ)
		}
		if binding, ok := x.info.aliases[name]; ok && binding.target != "" {
			return binding.target
		}
		return name
	case "member_access_expression":
		object := x.field(n, "expression")
		name := x.field(n, "name")
		if object == nil || name == nil {
			return ""
		}
		base := x.csharpExprPath(object)
		if base == "" {
			return ""
		}
		return base + "." + strings.TrimSpace(x.text(name))
	case "invocation_expression":
		fn := x.field(n, "function")
		if fn == nil {
			return ""
		}
		if x.nodeType(fn) == "member_access_expression" {
			return x.csharpExprPath(fn)
		}
		return ""
	case "object_creation_expression":
		typeNode := x.field(n, "type")
		if typeNode == nil {
			return ""
		}
		return x.resolveCSharpType(csharpTypeText(x.text(typeNode)))
	case "parenthesized_expression":
		for _, child := range namedChildren(n) {
			return x.csharpExprPath(child)
		}
	case "this_expression":
		if x.info.currentType != "" {
			return x.resolveCSharpType(x.info.currentType)
		}
		return "this"
	case "qualified_name", "alias_qualified_name":
		return strings.TrimSpace(x.text(n))
	}
	return ""
}

func (x *tsExtractor) resolveCSharpType(name string) string {
	name = strings.TrimSpace(name)
	name = strings.TrimPrefix(name, "global::")
	if name == "" {
		return ""
	}
	if binding, ok := x.info.aliases[name]; ok && binding.target != "" {
		return strings.TrimPrefix(binding.target, "global::")
	}
	return name
}

func csharpTypeText(text string) string {
	text = strings.TrimSpace(text)
	text = strings.TrimPrefix(text, "global::")
	if idx := strings.IndexByte(text, '<'); idx >= 0 {
		text = text[:idx]
	}
	text = strings.TrimSuffix(strings.TrimSpace(text), "?")
	return strings.TrimSpace(text)
}

func firstPathSegment(value string) string {
	if idx := strings.IndexByte(value, '.'); idx >= 0 {
		return value[:idx]
	}
	return value
}
