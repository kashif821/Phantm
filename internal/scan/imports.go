package scan

import (
	"regexp"
	"strings"
)

type importAlias struct {
	target string
	symbol bool
}

type importInfo struct {
	aliases       map[string]importAlias
	inlineModules map[int]string
}

func extractImports(language string, original, codeMasked []byte) importInfo {
	info := importInfo{
		aliases:       make(map[string]importAlias),
		inlineModules: make(map[int]string),
	}
	switch language {
	case "python":
		commentMasked := maskSource(original, maskConfigFor(language), true)
		parsePythonImports(commentMasked, codeMasked, &info)
	case "javascript", "typescript":
		commentMasked := maskSource(original, maskConfigFor(language), true)
		parseJSImports(commentMasked, codeMasked, &info)
	}
	return info
}

var pythonFromRE = regexp.MustCompile(`^from\s+([.\w]+)\s+import\s+(.+)$`)

func parsePythonImports(commentMasked, codeMasked []byte, info *importInfo) {
	offset := 0
	for _, rawLine := range strings.Split(string(commentMasked), "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		lineStart := offset
		offset += len(rawLine) + 1
		trimmed := strings.TrimLeft(line, " \t")
		if trimmed == "" {
			continue
		}
		indent := len(line) - len(trimmed)
		if !isCodeOffset(codeMasked, lineStart+indent) {
			continue
		}
		switch {
		case strings.HasPrefix(trimmed, "import "):
			parsePythonImportList(strings.TrimSpace(strings.TrimPrefix(trimmed, "import ")), info)
		case strings.HasPrefix(trimmed, "from "):
			match := pythonFromRE.FindStringSubmatch(trimmed)
			if len(match) != 3 {
				continue
			}
			parsePythonFromItems(match[1], match[2], info)
		}
	}
}

func parsePythonImportList(rest string, info *importInfo) {
	for _, item := range strings.Split(rest, ",") {
		fields := strings.Fields(cleanPythonToken(item))
		if len(fields) == 0 || fields[0] == "" {
			continue
		}
		module := fields[0]
		if module == "*" {
			continue
		}
		if len(fields) >= 3 && fields[1] == "as" {
			local := cleanPythonToken(fields[2])
			if validIdentifier(local) && module != "" {
				info.aliases[local] = importAlias{target: module}
			}
			continue
		}
		root := strings.Split(module, ".")[0]
		if validIdentifier(root) {
			info.aliases[root] = importAlias{target: root}
		}
	}
}

func parsePythonFromItems(module, rest string, info *importInfo) {
	rest = strings.TrimSpace(rest)
	rest = strings.TrimPrefix(rest, "(")
	rest = strings.TrimSuffix(rest, ")")
	for _, item := range strings.Split(rest, ",") {
		fields := strings.Fields(cleanPythonToken(item))
		if len(fields) == 0 || fields[0] == "" || fields[0] == "*" {
			continue
		}
		imported := fields[0]
		local := imported
		if len(fields) >= 3 && fields[1] == "as" {
			local = cleanPythonToken(fields[2])
		}
		if validIdentifier(local) {
			info.aliases[local] = importAlias{
				target: module + "." + imported,
				symbol: true,
			}
		}
	}
}

func cleanPythonToken(value string) string {
	value = strings.TrimSpace(value)
	value = strings.Trim(value, ",()[]")
	return value
}

var (
	jsRequireDefaultRE     = regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*(?:'([^']+)'|"([^"]+)")\s*\)`)
	jsRequirePropertyRE    = regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*(?:'([^']+)'|"([^"]+)")\s*\)\s*\.\s*([A-Za-z_$][\w$]*)`)
	jsRequireDestructureRE = regexp.MustCompile(`\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\s*\(\s*(?:'([^']+)'|"([^"]+)")\s*\)`)
	jsImportNamespaceRE    = regexp.MustCompile(`\bimport\s+\*\s+as\s+([A-Za-z_$][\w$]*)\s+from\s+(?:'([^']+)'|"([^"]+)")`)
	jsImportDefaultNamedRE = regexp.MustCompile(`\bimport\s+([A-Za-z_$][\w$]*)\s*,\s*\{([^}]*)\}\s*from\s+(?:'([^']+)'|"([^"]+)")`)
	jsImportNamedRE        = regexp.MustCompile(`\bimport\s*\{([^}]*)\}\s*from\s+(?:'([^']+)'|"([^"]+)")`)
	jsImportDefaultRE      = regexp.MustCompile(`\bimport\s+([A-Za-z_$][\w$]*)\s+from\s+(?:'([^']+)'|"([^"]+)")`)
	jsInlineRequireRE      = regexp.MustCompile(`\brequire\s*\(\s*(?:'([^']+)'|"([^"]+)")\s*\)`)
)

func parseJSImports(commentMasked, codeMasked []byte, info *importInfo) {
	for _, loc := range jsRequireDefaultRE.FindAllSubmatchIndex(commentMasked, -1) {
		if !isCodeOffset(codeMasked, loc[0]) {
			continue
		}
		local := groupValue(commentMasked, loc, 1)
		module := firstGroupValue(commentMasked, loc, 2, 3)
		addModuleAlias(info, local, module)
	}
	for _, loc := range jsRequirePropertyRE.FindAllSubmatchIndex(commentMasked, -1) {
		if !isCodeOffset(codeMasked, loc[0]) {
			continue
		}
		local := groupValue(commentMasked, loc, 1)
		module := normalizeModule(firstGroupValue(commentMasked, loc, 2, 3))
		property := groupValue(commentMasked, loc, 4)
		if validJSIdentifier(local) && module != "" && property != "" {
			info.aliases[local] = importAlias{target: module + "." + property, symbol: true}
		}
	}
	for _, loc := range jsRequireDestructureRE.FindAllSubmatchIndex(commentMasked, -1) {
		if !isCodeOffset(codeMasked, loc[0]) {
			continue
		}
		bindings := groupValue(commentMasked, loc, 1)
		module := firstGroupValue(commentMasked, loc, 2, 3)
		parseJSBindings(bindings, module, info)
	}
	for _, loc := range jsImportNamespaceRE.FindAllSubmatchIndex(commentMasked, -1) {
		if !isCodeOffset(codeMasked, loc[0]) {
			continue
		}
		local := groupValue(commentMasked, loc, 1)
		module := firstGroupValue(commentMasked, loc, 2, 3)
		addModuleAlias(info, local, module)
	}
	for _, loc := range jsImportDefaultNamedRE.FindAllSubmatchIndex(commentMasked, -1) {
		if !isCodeOffset(codeMasked, loc[0]) {
			continue
		}
		local := groupValue(commentMasked, loc, 1)
		bindings := groupValue(commentMasked, loc, 2)
		module := firstGroupValue(commentMasked, loc, 3, 4)
		addModuleAlias(info, local, module)
		parseJSBindings(bindings, module, info)
	}
	for _, loc := range jsImportNamedRE.FindAllSubmatchIndex(commentMasked, -1) {
		if !isCodeOffset(codeMasked, loc[0]) {
			continue
		}
		bindings := groupValue(commentMasked, loc, 1)
		module := firstGroupValue(commentMasked, loc, 2, 3)
		parseJSBindings(bindings, module, info)
	}
	for _, loc := range jsImportDefaultRE.FindAllSubmatchIndex(commentMasked, -1) {
		if !isCodeOffset(codeMasked, loc[0]) {
			continue
		}
		local := groupValue(commentMasked, loc, 1)
		module := firstGroupValue(commentMasked, loc, 2, 3)
		addModuleAlias(info, local, module)
	}
	for _, loc := range jsInlineRequireRE.FindAllSubmatchIndex(commentMasked, -1) {
		if !isCodeOffset(codeMasked, loc[0]) {
			continue
		}
		module := normalizeModule(firstGroupValue(commentMasked, loc, 1, 2))
		if module != "" {
			info.inlineModules[loc[0]] = module
		}
	}
}

func addModuleAlias(info *importInfo, local, module string) {
	local = strings.TrimSpace(local)
	module = normalizeModule(module)
	if validJSIdentifier(local) && module != "" {
		info.aliases[local] = importAlias{target: module}
	}
}

func parseJSBindings(bindings, module string, info *importInfo) {
	module = normalizeModule(module)
	if module == "" {
		return
	}
	for _, raw := range strings.Split(bindings, ",") {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		if eq := strings.IndexByte(item, '='); eq >= 0 {
			item = strings.TrimSpace(item[:eq])
		}
		key := item
		local := item
		if colon := strings.IndexByte(item, ':'); colon >= 0 {
			key = strings.TrimSpace(item[:colon])
			local = strings.TrimSpace(item[colon+1:])
		} else if fields := strings.Fields(item); len(fields) == 3 && fields[1] == "as" {
			key = fields[0]
			local = fields[2]
		}
		key = strings.Trim(key, `"'`)
		local = strings.Trim(local, `"'`)
		if validJSIdentifier(local) && key != "" {
			info.aliases[local] = importAlias{
				target: module + "." + key,
				symbol: true,
			}
		}
	}
}

func normalizeModule(module string) string {
	module = strings.TrimSpace(module)
	module = strings.TrimPrefix(module, "node:")
	return module
}

func groupValue(source []byte, loc []int, group int) string {
	index := group * 2
	if index+1 >= len(loc) || loc[index] < 0 || loc[index+1] < 0 {
		return ""
	}
	return string(source[loc[index]:loc[index+1]])
}

func firstGroupValue(source []byte, loc []int, groups ...int) string {
	for _, group := range groups {
		if value := groupValue(source, loc, group); value != "" {
			return value
		}
	}
	return ""
}

func isCodeOffset(codeMasked []byte, offset int) bool {
	if offset < 0 || offset >= len(codeMasked) {
		return false
	}
	switch codeMasked[offset] {
	case ' ', '\t', '\r', '\n':
		return false
	default:
		return true
	}
}

func validIdentifier(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (i > 0 && c >= '0' && c <= '9') {
			continue
		}
		return false
	}
	return true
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

func splitFirstSegment(name string) (first, rest string) {
	if dot := strings.IndexByte(name, '.'); dot >= 0 {
		return name[:dot], name[dot+1:]
	}
	return name, ""
}

func resolveImportAlias(language string, name string, start int, info importInfo) string {
	if language != "python" && language != "javascript" && language != "typescript" {
		return name
	}
	if module, ok := info.inlineModules[start]; ok {
		if first, rest := splitFirstSegment(name); first == "require" {
			if rest == "" {
				return module
			}
			return module + "." + rest
		}
	}
	first, rest := splitFirstSegment(name)
	alias, ok := info.aliases[first]
	if !ok {
		return name
	}
	if alias.symbol {
		if rest == "" {
			return alias.target
		}
		return alias.target + "." + rest
	}
	if rest == "" {
		return name
	}
	return alias.target + "." + rest
}
