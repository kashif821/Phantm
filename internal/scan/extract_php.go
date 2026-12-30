package scan

import (
	"strings"

	"github.com/odvcencio/gotreesitter"
)

func (x *tsExtractor) extractPHP(root *gotreesitter.Node) {
	x.walk(root, func(n *gotreesitter.Node) bool {
		switch x.nodeType(n) {
		case "function_call_expression":
			fn := x.field(n, "function")
			if fn == nil {
				return true
			}
			names := x.phpFunctionCandidates(fn)
			if x.matchCandidates(names, n) {
				x.emitMatchedNode(n)
			}
		case "member_call_expression", "nullsafe_member_call_expression":
			nameNode := x.field(n, "name")
			if nameNode == nil {
				return true
			}
			method := strings.TrimSpace(x.text(nameNode))
			if method != "" && x.matchCandidates([]string{"->" + method}, n) {
				x.emitMatchedNode(n)
			}
		case "scoped_call_expression":
			scope := x.field(n, "scope")
			nameNode := x.field(n, "name")
			if scope == nil || nameNode == nil {
				return true
			}
			scopePath := x.phpExprPath(scope)
			method := strings.TrimSpace(x.text(nameNode))
			if scopePath == "" || method == "" {
				return true
			}
			names := x.phpCandidates(scopePath + "::" + method)
			if x.matchCandidates(names, n) {
				x.emitMatchedNode(n)
			}
		case "object_creation_expression":
			nameNode := x.field(n, "name")
			if nameNode == nil {
				nameNode = childOfType(x, n, "name", "qualified_name", "dynamic_variable_name")
			}
			if nameNode == nil {
				return true
			}
			names := x.phpClassCandidates(x.text(nameNode))
			if x.matchCandidates(names, n) {
				x.emitMatchedNode(n)
			}
		case "shell_command_expression":
			if x.matchName("`", n) {
				x.emitMatchedNode(n)
			}
		case "include_expression":
			keyword := phpIncludeKeyword(x.text(n))
			if keyword != "" && x.matchCandidates([]string{keyword}, n) {
				x.emitMatchedNode(n)
			}
		}
		return true
	})
}

func (x *tsExtractor) phpExprPath(n *gotreesitter.Node) string {
	if x == nil || n == nil {
		return ""
	}
	switch x.nodeType(n) {
	case "name", "variable_name", "qualified_name":
		return strings.TrimSpace(x.text(n))
	case "relative_scope":
		return strings.TrimSpace(x.text(n))
	case "parenthesized_expression":
		for _, child := range namedChildren(n) {
			return x.phpExprPath(child)
		}
	}
	return strings.TrimSpace(x.text(n))
}

func (x *tsExtractor) phpFunctionCandidates(fn *gotreesitter.Node) []string {
	raw := strings.TrimSpace(x.text(fn))
	if raw == "" {
		return nil
	}
	if x.nodeType(fn) == "variable_name" {
		return []string{raw}
	}
	resolved := x.phpResolveName(raw)
	names := appendUnique(nil, x.phpCandidates(resolved)...)
	if resolved == strings.TrimLeft(strings.TrimSpace(raw), "\\") {
		names = appendUnique(names, x.phpCandidates(raw)...)
	}
	return names
}

func (x *tsExtractor) phpClassCandidates(raw string) []string {
	resolved := x.phpResolveClass(raw)
	names := appendUnique(nil, x.phpCandidates(resolved)...)
	if resolved == strings.TrimLeft(strings.TrimSpace(raw), "\\") {
		names = appendUnique(names, x.phpCandidates(raw)...)
	}
	return names
}

// phpResolveName resolves a function or class name using use aliases and
// namespace context.
func (x *tsExtractor) phpResolveName(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	trimmed := strings.TrimPrefix(raw, "\\")
	if trimmed == "" {
		return ""
	}
	parts := strings.Split(trimmed, "\\")
	if binding, ok := x.info.aliases[parts[0]]; ok {
		parts[0] = binding.target
		return strings.Join(parts, "\\")
	}
	if !strings.HasPrefix(raw, "\\") && x.info.namespace != "" && len(parts) > 1 {
		return x.info.namespace + "\\" + trimmed
	}
	return trimmed
}

func (x *tsExtractor) phpResolveClass(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	trimmed := strings.TrimPrefix(raw, "\\")
	if trimmed == "" {
		return ""
	}
	parts := strings.Split(trimmed, "\\")
	if binding, ok := x.info.aliases[parts[0]]; ok {
		parts[0] = binding.target
		return strings.Join(parts, "\\")
	}
	if !strings.HasPrefix(raw, "\\") && x.info.namespace != "" {
		return x.info.namespace + "\\" + trimmed
	}
	return trimmed
}

func (x *tsExtractor) phpCandidates(name string) []string {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
	}
	var out []string
	add := func(candidate string) {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			return
		}
		out = appendUnique(out, candidate)
	}
	add(name)
	trimmed := strings.TrimLeft(name, "\\")
	add(trimmed)
	if strings.Contains(trimmed, "\\") {
		add(strings.ReplaceAll(trimmed, "\\", "."))
	}
	return out
}

func phpIncludeKeyword(text string) string {
	fields := strings.Fields(strings.TrimSpace(text))
	if len(fields) == 0 {
		return ""
	}
	keyword := strings.ToLower(fields[0])
	switch keyword {
	case "include", "include_once", "require", "require_once":
		return keyword
	default:
		return ""
	}
}
