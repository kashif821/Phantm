package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/odvcencio/gotreesitter"

	"github.com/kashif821/phantm/internal/policy"
)

type aliasBinding struct {
	target string
	symbol bool
}

type languageInfo struct {
	aliases         map[string]aliasBinding
	variables       map[string]string
	staticTypes     []string
	staticWildcards []string
	usingNamespaces []string
	namespace       string
	currentType     string
	tsPaths         []tsPathMapping
}

func newLanguageInfo() *languageInfo {
	return &languageInfo{
		aliases:   make(map[string]aliasBinding),
		variables: make(map[string]string),
	}
}

func namedChildren(n *gotreesitter.Node) []*gotreesitter.Node {
	if n == nil {
		return nil
	}
	out := make([]*gotreesitter.Node, 0, n.NamedChildCount())
	for i := 0; i < n.NamedChildCount(); i++ {
		if child := n.NamedChild(i); child != nil {
			out = append(out, child)
		}
	}
	return out
}

func childOfType(x *tsExtractor, n *gotreesitter.Node, types ...string) *gotreesitter.Node {
	if n == nil {
		return nil
	}
	for i := 0; i < n.NamedChildCount(); i++ {
		child := n.NamedChild(i)
		if child == nil {
			continue
		}
		t := x.nodeType(child)
		for _, want := range types {
			if t == want {
				return child
			}
		}
	}
	return nil
}

func (x *tsExtractor) preprocess(root *gotreesitter.Node) {
	if root == nil || x.info == nil {
		return
	}
	switch x.langID {
	case "python":
		x.preprocessPython(root)
	case "javascript", "typescript":
		x.preprocessJS(root)
	case "java":
		x.preprocessJava(root)
	case "csharp":
		x.preprocessCSharp(root)
	case "php":
		x.preprocessPHP(root)
	}
}

func (x *tsExtractor) preprocessPython(root *gotreesitter.Node) {
	walkNamed(root, func(n *gotreesitter.Node) bool {
		switch x.nodeType(n) {
		case "import_statement":
			for _, child := range namedChildren(n) {
				switch x.nodeType(child) {
				case "dotted_name":
					module := strings.TrimSpace(x.text(child))
					if module != "" {
						rootName := strings.Split(module, ".")[0]
						x.info.aliases[rootName] = aliasBinding{target: rootName}
					}
				case "aliased_import":
					nameNode := x.field(child, "name")
					aliasNode := x.field(child, "alias")
					module := ""
					if nameNode != nil {
						module = strings.TrimSpace(x.text(nameNode))
					}
					alias := ""
					if aliasNode != nil {
						alias = strings.TrimSpace(x.text(aliasNode))
					}
					if alias != "" && module != "" {
						x.info.aliases[alias] = aliasBinding{target: module}
					}
				}
			}
		case "import_from_statement":
			x.parsePythonFromImport(n)
		}
		return true
	})
}

func (x *tsExtractor) parsePythonFromImport(n *gotreesitter.Node) {
	moduleNode := x.field(n, "module_name")
	module := ""
	if moduleNode != nil {
		module = strings.TrimSpace(x.text(moduleNode))
	}
	for _, child := range namedChildren(n) {
		if moduleNode != nil && child.StartByte() == moduleNode.StartByte() && child.EndByte() == moduleNode.EndByte() {
			continue
		}
		switch x.nodeType(child) {
		case "aliased_import":
			nameNode := x.field(child, "name")
			aliasNode := x.field(child, "alias")
			imported := ""
			if nameNode != nil {
				imported = strings.TrimSpace(x.text(nameNode))
			}
			local := ""
			if aliasNode != nil {
				local = strings.TrimSpace(x.text(aliasNode))
			}
			if local == "" {
				local = lastDottedSegment(imported)
			}
			if local != "" && imported != "" {
				x.info.aliases[local] = aliasBinding{target: pythonJoinImport(module, imported), symbol: true}
			}
		case "dotted_name", "identifier":
			imported := strings.TrimSpace(x.text(child))
			if imported == "" || imported == "*" {
				continue
			}
			local := lastDottedSegment(imported)
			if local != "" {
				x.info.aliases[local] = aliasBinding{target: pythonJoinImport(module, imported), symbol: true}
			}
		case "wildcard_import":
			// Wildcard imports are intentionally not expanded.
		}
	}
}

func pythonJoinImport(module, imported string) string {
	if module == "" {
		return imported
	}
	if strings.HasSuffix(module, ".") {
		return module + imported
	}
	if imported == "" {
		return module
	}
	return module + "." + imported
}

func lastDottedSegment(value string) string {
	value = strings.TrimSpace(value)
	value = strings.TrimPrefix(value, ":")
	if idx := strings.LastIndexAny(value, ".\\"); idx >= 0 && idx+1 < len(value) {
		return value[idx+1:]
	}
	return value
}

func (x *tsExtractor) preprocessJS(root *gotreesitter.Node) {
	if x.langID == "typescript" {
		x.info.tsPaths = loadTSPaths(x.filePath)
	}
	walkNamed(root, func(n *gotreesitter.Node) bool {
		switch x.nodeType(n) {
		case "import_statement":
			x.parseJSImportStatement(n)
		case "variable_declarator":
			x.parseJSVariableDeclarator(n)
		}
		return true
	})
}

func (x *tsExtractor) parseJSImportStatement(n *gotreesitter.Node) {
	sourceNode := x.field(n, "source")
	module := ""
	if sourceNode != nil {
		module = x.resolveModulePath(stripQuotes(x.text(sourceNode)))
	}
	if module == "" {
		return
	}
	var clause *gotreesitter.Node
	for _, child := range namedChildren(n) {
		switch x.nodeType(child) {
		case "import_clause", "import_require_clause":
			clause = child
		}
	}
	if clause == nil {
		return
	}
	if x.nodeType(clause) == "import_require_clause" {
		if sourceNode == nil {
			for _, child := range namedChildren(clause) {
				if x.nodeType(child) == "string" {
					module = x.resolveModulePath(stripQuotes(x.text(child)))
					break
				}
			}
		}
		for _, child := range namedChildren(clause) {
			if x.nodeType(child) == "identifier" {
				x.info.aliases[x.text(child)] = aliasBinding{target: module}
				break
			}
		}
		return
	}
	for _, child := range namedChildren(clause) {
		switch x.nodeType(child) {
		case "identifier":
			x.info.aliases[x.text(child)] = aliasBinding{target: module}
		case "namespace_import":
			for _, part := range namedChildren(child) {
				if x.nodeType(part) == "identifier" {
					x.info.aliases[x.text(part)] = aliasBinding{target: module}
				}
			}
		case "named_imports":
			for _, spec := range namedChildren(child) {
				if x.nodeType(spec) != "import_specifier" {
					continue
				}
				nameNode := x.field(spec, "name")
				aliasNode := x.field(spec, "alias")
				name := ""
				if nameNode != nil {
					name = strings.Trim(stripQuotes(x.text(nameNode)), " \t")
				}
				local := name
				if aliasNode != nil && x.text(aliasNode) != "" {
					local = x.text(aliasNode)
				}
				if name != "" && local != "" {
					x.info.aliases[local] = aliasBinding{target: module + "." + name, symbol: true}
				}
			}
		}
	}
}

func (x *tsExtractor) parseJSVariableDeclarator(n *gotreesitter.Node) {
	value := x.field(n, "value")
	nameNode := x.field(n, "name")
	if value == nil || nameNode == nil {
		return
	}
	module, property := x.requireCallInfo(value)
	if module == "" {
		return
	}
	if property != "" {
		if local := x.text(nameNode); validJSIdentifier(local) {
			x.info.aliases[local] = aliasBinding{target: module + "." + property, symbol: true}
		}
		return
	}
	switch x.nodeType(nameNode) {
	case "identifier":
		local := x.text(nameNode)
		if validJSIdentifier(local) {
			x.info.aliases[local] = aliasBinding{target: module}
		}
	case "object_pattern":
		for _, entry := range namedChildren(nameNode) {
			switch x.nodeType(entry) {
			case "pair_pattern":
				keyNode := x.field(entry, "key")
				valueNode := x.field(entry, "value")
				if keyNode == nil || valueNode == nil {
					continue
				}
				key := strings.Trim(stripQuotes(x.text(keyNode)), " \t")
				local := strings.TrimSpace(x.text(valueNode))
				if strings.HasPrefix(local, "...") {
					local = strings.TrimPrefix(local, "...")
				}
				if key != "" && validJSIdentifier(local) {
					x.info.aliases[local] = aliasBinding{target: module + "." + key, symbol: true}
				}
			case "shorthand_property_identifier_pattern", "identifier":
				key := x.text(entry)
				if key != "" && validJSIdentifier(key) {
					x.info.aliases[key] = aliasBinding{target: module + "." + key, symbol: true}
				}
			}
		}
	}
}

// requireCallInfo recognizes require('module') and require('module').property
// (including the TS import cp = require('module') clause shape).
func (x *tsExtractor) requireCallInfo(n *gotreesitter.Node) (module, property string) {
	if n == nil {
		return "", ""
	}
	typ := x.nodeType(n)
	if typ == "member_expression" {
		object := x.field(n, "object")
		prop := x.field(n, "property")
		if object == nil || prop == nil {
			return "", ""
		}
		module, _ = x.requireCallInfo(object)
		if module == "" {
			return "", ""
		}
		return module, strings.TrimSpace(x.text(prop))
	}
	if typ == "import_require_clause" {
		for _, child := range namedChildren(n) {
			if x.nodeType(child) == "string" {
				return x.resolveModulePath(stripQuotes(x.text(child))), ""
			}
		}
		return "", ""
	}
	if typ != "call_expression" {
		// Some TypeScript grammar versions wrap require in a call_expression
		// with a member expression; keep the fallback conservative.
		return "", ""
	}
	fn := x.field(n, "function")
	if fn == nil || x.nodeType(fn) != "identifier" || x.text(fn) != "require" {
		return "", ""
	}
	args := x.field(n, "arguments")
	if args == nil {
		return "", ""
	}
	for _, child := range namedChildren(args) {
		if x.nodeType(child) == "string" {
			return x.resolveModulePath(stripQuotes(x.text(child))), ""
		}
	}
	return "", ""
}

func validJSIdentifier(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (i > 0 && c >= '0' && c <= '9') {
			continue
		}
		return false
	}
	return true
}

func normalizeModule(module string) string {
	module = strings.TrimSpace(module)
	module = strings.TrimPrefix(module, "node:")
	if module == "fs/promises" {
		return "fs.promises"
	}
	return module
}

func (x *tsExtractor) resolveModulePath(module string) string {
	module = normalizeModule(module)
	if module == "" || len(x.info.tsPaths) == 0 {
		return module
	}
	for _, mapping := range x.info.tsPaths {
		if mapping.pattern == "*" {
			continue
		}
		if mapping.hasStar {
			prefix := strings.TrimSuffix(mapping.pattern, "*")
			if strings.HasPrefix(module, prefix) {
				rest := strings.TrimPrefix(module, prefix)
				return strings.TrimPrefix(strings.Replace(mapping.target, "*", rest, 1), "./")
			}
			continue
		}
		if module == mapping.pattern {
			return strings.TrimPrefix(mapping.target, "./")
		}
	}
	return module
}

type tsPathMapping struct {
	pattern string
	target  string
	hasStar bool
}

func loadTSPaths(filePath string) []tsPathMapping {
	dir := filepath.Dir(filePath)
	for depth := 0; depth < 8; depth++ {
		for _, name := range []string{"tsconfig.json", "jsconfig.json"} {
			path := filepath.Join(dir, name)
			data, err := os.ReadFile(path)
			if err == nil && len(data) <= policy.MaxFileSize {
				if mappings := parseTSPaths(data); len(mappings) > 0 {
					return mappings
				}
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return nil
}

func parseTSPaths(data []byte) []tsPathMapping {
	cleaned := stripJSONC(data)
	var cfg struct {
		CompilerOptions struct {
			BaseURL string              `json:"baseUrl"`
			Paths   map[string][]string `json:"paths"`
		} `json:"compilerOptions"`
	}
	if err := json.Unmarshal(cleaned, &cfg); err != nil {
		return nil
	}
	var out []tsPathMapping
	keys := make([]string, 0, len(cfg.CompilerOptions.Paths))
	for key := range cfg.CompilerOptions.Paths {
		keys = append(keys, key)
	}
	// Deterministic ordering with exact aliases before wildcard aliases.
	sortStrings(keys)
	for _, key := range keys {
		targets := cfg.CompilerOptions.Paths[key]
		if len(targets) == 0 {
			continue
		}
		out = append(out, tsPathMapping{
			pattern: key,
			target:  targets[0],
			hasStar: strings.Contains(key, "*"),
		})
	}
	return out
}

func stripJSONC(data []byte) []byte {
	var out []byte
	inString := false
	escaped := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inString {
			out = append(out, c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			out = append(out, c)
			continue
		}
		if c == '/' && i+1 < len(data) {
			if data[i+1] == '/' {
				for i < len(data) && data[i] != '\n' {
					i++
				}
				if i < len(data) {
					out = append(out, '\n')
				}
				continue
			}
			if data[i+1] == '*' {
				i += 2
				for i+1 < len(data) && !(data[i] == '*' && data[i+1] == '/') {
					if data[i] == '\n' {
						out = append(out, '\n')
					}
					i++
				}
				i++
				continue
			}
		}
		out = append(out, c)
	}
	// Remove trailing commas before } or ].
	text := string(out)
	var b strings.Builder
	inStr := false
	esc := false
	for i := 0; i < len(text); i++ {
		c := text[i]
		if inStr {
			b.WriteByte(c)
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			b.WriteByte(c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(text) && (text[j] == ' ' || text[j] == '\t' || text[j] == '\n' || text[j] == '\r') {
				j++
			}
			if j < len(text) && (text[j] == '}' || text[j] == ']') {
				continue
			}
		}
		b.WriteByte(c)
	}
	return []byte(b.String())
}

func sortStrings(values []string) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}

func (x *tsExtractor) preprocessJava(root *gotreesitter.Node) {
	walkNamed(root, func(n *gotreesitter.Node) bool {
		switch x.nodeType(n) {
		case "import_declaration":
			x.parseJavaImport(n)
		}
		return true
	})
	// Collect type declarations after imports so simple names can resolve.
	walkNamed(root, func(n *gotreesitter.Node) bool {
		switch x.nodeType(n) {
		case "class_declaration", "interface_declaration", "enum_declaration", "record_declaration":
			if name := x.field(n, "name"); name != nil {
				x.info.currentType = x.text(name)
			}
		}
		return true
	})
	walkNamed(root, func(n *gotreesitter.Node) bool {
		switch x.nodeType(n) {
		case "local_variable_declaration", "field_declaration":
			x.collectJavaVariables(n)
		case "formal_parameter", "spread_parameter", "inferred_parameters":
			x.collectJavaVariables(n)
		}
		return true
	})
}

func (x *tsExtractor) parseJavaImport(n *gotreesitter.Node) {
	text := strings.TrimSpace(x.text(n))
	if !strings.HasPrefix(text, "import ") {
		return
	}
	isStatic := strings.HasPrefix(text, "import static ")
	target := ""
	for _, child := range namedChildren(n) {
		switch x.nodeType(child) {
		case "scoped_identifier", "identifier":
			target = strings.TrimSpace(x.text(child))
		}
	}
	if target == "" {
		return
	}
	hasStar := strings.HasSuffix(strings.TrimSpace(strings.TrimSuffix(text, ";")), ".*") || strings.Contains(text, ".*")
	if isStatic {
		if hasStar {
			x.info.staticWildcards = append(x.info.staticWildcards, target)
		} else {
			x.info.aliases[lastDottedSegment(target)] = aliasBinding{target: target, symbol: true}
		}
		return
	}
	if hasStar {
		x.info.usingNamespaces = append(x.info.usingNamespaces, target)
		return
	}
	x.info.aliases[lastDottedSegment(target)] = aliasBinding{target: target}
}

func (x *tsExtractor) collectJavaVariables(n *gotreesitter.Node) {
	typeNode := x.field(n, "type")
	typeText := ""
	if typeNode != nil {
		typeText = javaTypeText(x.text(typeNode))
	}
	nameNode := x.field(n, "name")
	if typeText != "" && nameNode != nil && x.nodeType(n) == "formal_parameter" {
		x.info.variables[x.text(nameNode)] = typeText
		return
	}
	for _, child := range namedChildren(n) {
		switch x.nodeType(child) {
		case "variable_declarator":
			name := x.field(child, "name")
			if name == nil {
				continue
			}
			inferred := typeText
			if inferred == "" || inferred == "var" {
				value := x.field(child, "value")
				if value != nil && x.nodeType(value) == "object_creation_expression" {
					if t := x.field(value, "type"); t != nil {
						inferred = javaTypeText(x.text(t))
					}
				}
			}
			if inferred != "" && inferred != "var" {
				x.info.variables[x.text(name)] = inferred
			}
		}
	}
}

func javaTypeText(text string) string {
	text = strings.TrimSpace(text)
	if idx := strings.IndexByte(text, '<'); idx >= 0 {
		text = text[:idx]
	}
	text = strings.TrimSpace(text)
	text = strings.TrimSuffix(text, "[]")
	text = strings.TrimSpace(text)
	return text
}

func (x *tsExtractor) preprocessCSharp(root *gotreesitter.Node) {
	walkNamed(root, func(n *gotreesitter.Node) bool {
		if x.nodeType(n) == "using_directive" {
			x.parseCSharpUsing(n)
		}
		return true
	})
	walkNamed(root, func(n *gotreesitter.Node) bool {
		switch x.nodeType(n) {
		case "class_declaration", "struct_declaration", "record_declaration", "interface_declaration":
			if name := x.field(n, "name"); name != nil {
				x.info.currentType = x.text(name)
			}
		}
		return true
	})
	walkNamed(root, func(n *gotreesitter.Node) bool {
		switch x.nodeType(n) {
		case "variable_declaration":
			x.collectCSharpVariables(n)
		case "parameter":
			typeNode := x.field(n, "type")
			nameNode := x.field(n, "name")
			if typeNode != nil && nameNode != nil {
				t := strings.TrimSpace(x.text(typeNode))
				if t != "" && t != "var" {
					x.info.variables[x.text(nameNode)] = t
				}
			}
		}
		return true
	})
}

func (x *tsExtractor) parseCSharpUsing(n *gotreesitter.Node) {
	text := strings.TrimSpace(x.text(n))
	if !strings.HasPrefix(text, "using ") {
		return
	}
	isStatic := strings.Contains(text, " using static ") || strings.HasPrefix(text, "using static ")
	aliasNode := x.field(n, "name")
	if aliasNode != nil {
		target := ""
		passedAlias := false
		for _, child := range namedChildren(n) {
			if child.StartByte() == aliasNode.StartByte() && child.EndByte() == aliasNode.EndByte() {
				passedAlias = true
				continue
			}
			if passedAlias {
				target = x.text(child)
				break
			}
		}
		if target == "" {
			children := namedChildren(n)
			if len(children) >= 2 {
				target = x.text(children[1])
			}
		}
		if alias := strings.TrimSpace(x.text(aliasNode)); alias != "" && target != "" {
			x.info.aliases[alias] = aliasBinding{target: strings.TrimPrefix(target, "global::")}
		}
		return
	}
	target := ""
	for _, child := range namedChildren(n) {
		switch x.nodeType(child) {
		case "qualified_name", "identifier", "generic_name":
			target = strings.TrimSpace(x.text(child))
		}
	}
	if target == "" {
		return
	}
	target = strings.TrimPrefix(target, "global::")
	if isStatic {
		x.info.staticTypes = append(x.info.staticTypes, target)
	} else {
		x.info.usingNamespaces = append(x.info.usingNamespaces, target)
	}
}

func (x *tsExtractor) collectCSharpVariables(n *gotreesitter.Node) {
	typeNode := x.field(n, "type")
	if typeNode == nil {
		for _, child := range namedChildren(n) {
			if x.nodeType(child) == "implicit_type" {
				typeNode = child
				break
			}
		}
	}
	typeText := ""
	if typeNode != nil {
		typeText = strings.TrimSpace(x.text(typeNode))
	}
	for _, child := range namedChildren(n) {
		if x.nodeType(child) != "variable_declarator" {
			continue
		}
		nameNode := x.field(child, "name")
		if nameNode == nil {
			nameNode = childOfType(x, child, "identifier")
		}
		if nameNode == nil {
			continue
		}
		inferred := typeText
		if inferred == "" || inferred == "var" || strings.Contains(inferred, "var") {
			for _, part := range namedChildren(child) {
				if x.nodeType(part) == "object_creation_expression" {
					if t := x.field(part, "type"); t != nil {
						inferred = strings.TrimSpace(x.text(t))
						break
					}
				}
			}
		}
		if inferred != "" && inferred != "var" {
			x.info.variables[x.text(nameNode)] = inferred
		}
	}
}

func (x *tsExtractor) preprocessPHP(root *gotreesitter.Node) {
	walkNamed(root, func(n *gotreesitter.Node) bool {
		switch x.nodeType(n) {
		case "namespace_definition":
			if name := x.field(n, "name"); name != nil {
				x.info.namespace = strings.TrimPrefix(strings.TrimSpace(x.text(name)), "\\")
			}
		case "namespace_use_declaration":
			x.parsePHPUse(n)
		}
		return true
	})
}

func (x *tsExtractor) parsePHPUse(n *gotreesitter.Node) {
	for _, clause := range namedChildren(n) {
		if x.nodeType(clause) != "namespace_use_clause" {
			// Group use declarations contain nested clauses; walk them too.
			if x.nodeType(clause) == "namespace_use_group" {
				for _, nested := range namedChildren(clause) {
					if x.nodeType(nested) == "namespace_use_group_clause" || x.nodeType(nested) == "namespace_use_clause" {
						x.parsePHPUseText(x.text(nested))
					}
				}
			}
			continue
		}
		x.parsePHPUseText(x.text(clause))
	}
}

func (x *tsExtractor) parsePHPUseText(text string) {
	text = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(text), ";"))
	if text == "" {
		return
	}
	for _, part := range strings.Split(text, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lower := strings.ToLower(part)
		for _, prefix := range []string{"function ", "const "} {
			if strings.HasPrefix(lower, prefix) {
				part = strings.TrimSpace(part[len(prefix):])
				lower = strings.ToLower(part)
			}
		}
		target := part
		alias := ""
		if idx := strings.Index(lower, " as "); idx >= 0 {
			target = strings.TrimSpace(part[:idx])
			alias = strings.TrimSpace(part[idx+4:])
		}
		target = strings.TrimPrefix(target, "\\")
		target = strings.TrimSpace(target)
		if target == "" {
			continue
		}
		local := alias
		if local == "" {
			local = lastDottedSegment(strings.ReplaceAll(target, "\\", "."))
		}
		if local == "" {
			continue
		}
		x.info.aliases[local] = aliasBinding{target: target, symbol: true}
	}
}
