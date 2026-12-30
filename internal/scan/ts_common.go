package scan

import (
	"sort"
	"strconv"
	"strings"

	"github.com/odvcencio/gotreesitter"
	"github.com/odvcencio/gotreesitter/grammars/c_sharp"
	"github.com/odvcencio/gotreesitter/grammars/java"
	"github.com/odvcencio/gotreesitter/grammars/javascript"
	"github.com/odvcencio/gotreesitter/grammars/php"
	"github.com/odvcencio/gotreesitter/grammars/python"
	"github.com/odvcencio/gotreesitter/grammars/ruby"
	"github.com/odvcencio/gotreesitter/grammars/tsx"
	"github.com/odvcencio/gotreesitter/grammars/typescript"

	"github.com/kashif821/phantm/internal/policy"
)

func parserLanguage(languageID, ext string) *gotreesitter.Language {
	switch languageID {
	case "javascript":
		if ext == ".jsx" {
			return tsx.Language()
		}
		return javascript.Language()
	case "typescript":
		if ext == ".tsx" {
			return tsx.Language()
		}
		return typescript.Language()
	case "python":
		return python.Language()
	case "java":
		return java.Language()
	case "ruby":
		return ruby.Language()
	case "php":
		return php.Language()
	case "csharp":
		return c_sharp.Language()
	default:
		return nil
	}
}

type tsExtractor struct {
	filePath   string
	langID     string
	source     []byte
	lang       *gotreesitter.Language
	rules      *policy.RuleBook
	blocks     []indexedBlock
	skipRanges [][2]int
	info       *languageInfo
}

func newTSBlockExtractor(filePath string, source []byte, language policy.LanguageInfo, rules *policy.RuleBook) *tsExtractor {
	ext := strings.ToLower(filepathExt(filePath))
	if rules == nil {
		rules, _ = policy.NewRuleBook(nil, nil)
	}
	return &tsExtractor{
		filePath: filePath,
		langID:   language.ID,
		source:   source,
		lang:     parserLanguage(language.ID, ext),
		rules:    rules,
		info:     newLanguageInfo(),
	}
}

func filepathExt(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' || path[i] == '\\' {
			break
		}
		if path[i] == '.' {
			return path[i:]
		}
	}
	return ""
}

func (x *tsExtractor) text(n *gotreesitter.Node) string {
	if n == nil || x == nil {
		return ""
	}
	start := int(n.StartByte())
	end := int(n.EndByte())
	if start < 0 || start > len(x.source) {
		return ""
	}
	if end < start {
		end = start
	}
	if end > len(x.source) {
		end = len(x.source)
	}
	return string(x.source[start:end])
}

func (x *tsExtractor) nodeRange(n *gotreesitter.Node) (int, int, bool) {
	if n == nil {
		return 0, 0, false
	}
	start := int(n.StartByte())
	end := int(n.EndByte())
	if start < 0 || start >= len(x.source) || end <= start {
		return 0, 0, false
	}
	if end > len(x.source) {
		end = len(x.source)
	}
	return start, end, true
}

func (x *tsExtractor) lineOf(n *gotreesitter.Node) int {
	if n == nil {
		return 1
	}
	return int(n.StartPoint().Row) + 1
}

func (x *tsExtractor) endLineOf(n *gotreesitter.Node) int {
	if n == nil {
		return 1
	}
	row := int(n.EndPoint().Row) + 1
	if n.EndPoint().Column == 0 && row > 1 && int(n.EndByte()) > int(n.StartByte()) {
		// A node ending exactly at the start of the next line reports that line
		// as its end row. Keep reported ranges on the last line containing text.
		if end := int(n.EndByte()); end > 0 && x.source[end-1] == '\n' {
			row--
		}
	}
	return row
}

func (x *tsExtractor) field(n *gotreesitter.Node, name string) *gotreesitter.Node {
	if x == nil || n == nil || x.lang == nil {
		return nil
	}
	return n.ChildByFieldName(name, x.lang)
}

func (x *tsExtractor) nodeType(n *gotreesitter.Node) string {
	if x == nil || n == nil || x.lang == nil {
		return ""
	}
	return n.Type(x.lang)
}

func (x *tsExtractor) addNode(n *gotreesitter.Node) Block {
	start, _, ok := x.nodeRange(n)
	if !ok {
		return Block{}
	}
	block := Block{
		File:      x.filePath,
		Line:      x.lineOf(n),
		Snippet:   truncateRunes(x.text(n), maxSnippetRunes),
		Enclosing: x.enclosing(n),
		StartLine: x.lineOf(n),
		EndLine:   x.endLineOf(n),
	}
	x.blocks = append(x.blocks, indexedBlock{start: start, block: block})
	return block
}

func (x *tsExtractor) skipRange(n *gotreesitter.Node) {
	start, end, ok := x.nodeRange(n)
	if ok {
		x.skipRanges = append(x.skipRanges, [2]int{start, end})
	}
}

func (x *tsExtractor) inSkipRange(n *gotreesitter.Node) bool {
	start, end, ok := x.nodeRange(n)
	if !ok {
		return false
	}
	for _, r := range x.skipRanges {
		if start >= r[0] && end <= r[1] {
			return true
		}
	}
	return false
}

func (x *tsExtractor) matchName(name string, n *gotreesitter.Node) bool {
	if name == "" || n == nil {
		return false
	}
	matched, _ := x.rules.MatchCall(x.langID, name, x.text(n), true)
	return matched
}

// matchCandidates tests resolved call names in order and applies type-aware
// filtering for built-in regex rules in statically typed languages.
func (x *tsExtractor) matchCandidates(names []string, n *gotreesitter.Node) bool {
	if n == nil {
		return false
	}
	text := x.text(n)
	seen := make(map[string]struct{}, len(names))
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		rule, ok := x.rules.RuleFor(x.langID, name, text, true)
		if !ok {
			continue
		}
		if rule.Pattern != "" && rule.Builtin && (x.langID == "java" || x.langID == "csharp") {
			if !knownReceiverType(x.langID, name) {
				continue
			}
		}
		return true
	}
	return false
}

func (x *tsExtractor) emitMatchedNode(n *gotreesitter.Node, suppress ...*gotreesitter.Node) bool {
	if n == nil {
		return false
	}
	block := x.addNode(n)
	if block.File == "" {
		return false
	}
	for _, s := range suppress {
		if s != nil {
			x.skipRange(s)
		}
	}
	return true
}

func (x *tsExtractor) emitMatchedNodeWithSuppress(n, suppress *gotreesitter.Node) bool {
	return x.emitMatchedNode(n, suppress)
}

func (x *tsExtractor) enclosing(n *gotreesitter.Node) string {
	if x == nil || n == nil {
		return "<module>"
	}
	for cur := n; cur != nil; cur = cur.Parent() {
		switch x.langID {
		case "python":
			if cur.Type(x.lang) == "function_definition" {
				if name := x.field(cur, "name"); name != nil {
					return x.text(name)
				}
				return "<anonymous>"
			}
			if cur.Type(x.lang) == "lambda" {
				return "<lambda>"
			}
		case "ruby":
			switch cur.Type(x.lang) {
			case "method", "singleton_method":
				if name := x.field(cur, "name"); name != nil {
					return x.text(name)
				}
			}
		case "javascript", "typescript":
			if name := jsEnclosingName(x, cur); name != "" {
				return name
			}
		case "java", "csharp":
			switch cur.Type(x.lang) {
			case "method_declaration", "constructor_declaration", "constructor", "destructor_declaration":
				if name := x.field(cur, "name"); name != nil {
					return x.text(name)
				}
			case "local_function_statement":
				if name := x.field(cur, "name"); name != nil {
					return x.text(name)
				}
			}
		case "php":
			switch cur.Type(x.lang) {
			case "function_definition", "method_declaration":
				if name := x.field(cur, "name"); name != nil {
					return x.text(name)
				}
			case "anonymous_function_creation_expression", "arrow_function":
				return "<anonymous>"
			}
		}
	}
	return "<module>"
}

func jsEnclosingName(x *tsExtractor, cur *gotreesitter.Node) string {
	typ := cur.Type(x.lang)
	switch typ {
	case "function_declaration", "generator_function_declaration":
		if name := x.field(cur, "name"); name != nil {
			return x.text(name)
		}
	case "method_definition":
		if name := x.field(cur, "name"); name != nil {
			return x.text(name)
		}
	case "function_expression", "generator_function", "arrow_function":
		if name := x.field(cur, "name"); name != nil && x.text(name) != "" {
			return x.text(name)
		}
		parent := cur.Parent()
		if parent == nil {
			return ""
		}
		switch parent.Type(x.lang) {
		case "variable_declarator", "assignment_expression", "lexical_declaration":
			if name := x.field(parent, "name"); name != nil {
				return x.text(name)
			}
			if left := x.field(parent, "left"); left != nil {
				return x.text(left)
			}
		case "pair":
			if key := x.field(parent, "key"); key != nil {
				return x.text(key)
			}
		case "public_field_definition", "field_definition":
			if name := x.field(parent, "name"); name != nil {
				return x.text(name)
			}
		}
		return "<anonymous>"
	}
	return ""
}

func (x *tsExtractor) finish() []Block {
	sort.SliceStable(x.blocks, func(i, j int) bool {
		if x.blocks[i].start != x.blocks[j].start {
			return x.blocks[i].start < x.blocks[j].start
		}
		return x.blocks[i].block.Snippet < x.blocks[j].block.Snippet
	})
	blocks := make([]Block, 0, len(x.blocks))
	seen := make(map[string]struct{}, len(x.blocks))
	for _, item := range x.blocks {
		key := strconv.Itoa(item.start) + ":" + item.block.Snippet
		if _, duplicate := seen[key]; duplicate {
			continue
		}
		seen[key] = struct{}{}
		blocks = append(blocks, item.block)
	}
	return blocks
}

func walkNamed(n *gotreesitter.Node, visit func(*gotreesitter.Node) bool) {
	if n == nil {
		return
	}
	if !visit(n) {
		return
	}
	for i := 0; i < n.NamedChildCount(); i++ {
		child := n.NamedChild(i)
		if child != nil {
			walkNamed(child, visit)
		}
	}
}

func normalizeDotPath(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	parts := strings.Split(value, ".")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return strings.Join(parts, ".")
}

func stripQuotes(value string) string {
	value = strings.TrimSpace(value)
	if len(value) >= 2 {
		first, last := value[0], value[len(value)-1]
		if (first == '\'' && last == '\'') || (first == '"' && last == '"') || (first == '`' && last == '`') {
			return value[1 : len(value)-1]
		}
	}
	return value
}

func joinNonEmpty(parts ...string) string {
	var out []string
	for _, part := range parts {
		if part != "" {
			out = append(out, part)
		}
	}
	return strings.Join(out, ".")
}

// knownReceiverType reports whether a matching regexp rule has a recognized
// receiver type in Java or C#. Both languages intentionally reject pattern
// matches on bare/unknown receiver names such as statement.executeQuery when
// the declaration or import of the receiver is unknown.
func knownReceiverType(langID, fullName string) bool {
	fullName = strings.TrimSpace(fullName)
	if fullName == "" {
		return false
	}
	receiver := fullName
	if idx := strings.LastIndex(receiver, "."); idx > 0 {
		receiver = receiver[:idx]
	} else {
		receiver = ""
	}
	if receiver == "" {
		return false
	}
	parts := strings.Split(receiver, ".")
	for i := 1; i <= len(parts); i++ {
		prefix := strings.Join(parts[:i], ".")
		if knownLanguageType(langID, prefix) {
			return true
		}
	}
	return false
}

func knownLanguageType(langID, typeName string) bool {
	typeName = strings.TrimSpace(strings.TrimPrefix(typeName, "\\"))
	if typeName == "" {
		return false
	}
	base := typeName
	if idx := strings.LastIndex(base, "."); idx >= 0 {
		base = base[idx+1:]
	}
	switch langID {
	case "java":
		for _, prefix := range []string{
			"java.", "javax.", "jakarta.", "org.springframework.", "org.hibernate.",
			"com.fasterxml.", "com.thoughtworks.", "org.yaml.", "freemarker.",
			"org.thymeleaf.", "okhttp3.", "org.apache.",
		} {
			if strings.HasPrefix(typeName, prefix) {
				return true
			}
		}
		return javaKnownTypes[base]
	case "csharp":
		for _, prefix := range []string{
			"System.", "Microsoft.", "Newtonsoft.", "RestSharp.", "MySql.", "Npgsql.",
		} {
			if strings.HasPrefix(typeName, prefix) {
				return true
			}
		}
		return csharpKnownTypes[base]
	default:
		return true
	}
}

var javaKnownTypes = map[string]bool{
	"Runtime": true, "ProcessBuilder": true, "System": true, "Class": true,
	"URL": true, "HttpURLConnection": true, "HttpClient": true, "RestTemplate": true,
	"OkHttpClient": true, "ObjectInputStream": true, "XMLDecoder": true,
	"ObjectMapper": true, "XStream": true, "Yaml": true, "File": true,
	"Files": true, "FileInputStream": true, "FileOutputStream": true,
	"FileReader": true, "FileWriter": true, "RandomAccessFile": true,
	"MessageDigest": true, "Cipher": true, "KeyFactory": true,
	"ScriptEngine": true, "ScriptEngineManager": true, "Statement": true,
	"PreparedStatement": true, "Connection": true, "ResultSet": true,
	"JdbcTemplate": true, "Template": true, "SpelExpressionParser": true,
	"ExpressionFactory": true, "TemplateEngine": true, "Process": true,
}

var csharpKnownTypes = map[string]bool{
	"Process": true, "ProcessStartInfo": true, "BinaryFormatter": true,
	"JavaScriptSerializer": true, "XmlSerializer": true,
	"NetDataContractSerializer": true, "LosFormatter": true,
	"SoapFormatter": true, "DataContractSerializer": true, "DataSet": true,
	"ObjectStateFormatter": true, "XamlReader": true, "File": true,
	"FileInfo": true, "Directory": true, "FileStream": true,
	"StreamReader": true, "StreamWriter": true, "HttpClient": true,
	"WebClient": true, "WebRequest": true, "HttpWebRequest": true,
	"RestClient": true, "SqlCommand": true, "SqlDataAdapter": true,
	"IDbCommand": true, "DbCommand": true, "MD5": true, "SHA1": true,
	"DES": true, "TripleDES": true, "RC2": true, "Assembly": true,
	"Type": true, "Activator": true, "CSharpScript": true,
	"TempFileCollection": true, "CSharpCodeProvider": true,
}
