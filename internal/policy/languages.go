package policy

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// LanguageInfo describes a source language accepted by the scanner.
type LanguageInfo struct {
	ID         string
	Name       string
	Extensions []string
}

var supportedLanguages = []LanguageInfo{
	{ID: "go", Name: "Go", Extensions: []string{".go"}},
	{ID: "javascript", Name: "JavaScript", Extensions: []string{".js", ".jsx", ".mjs", ".cjs"}},
	{ID: "typescript", Name: "TypeScript", Extensions: []string{".ts", ".tsx", ".mts", ".cts"}},
	{ID: "python", Name: "Python", Extensions: []string{".py", ".pyw"}},
	{ID: "java", Name: "Java", Extensions: []string{".java"}},
	{ID: "ruby", Name: "Ruby", Extensions: []string{".rb", ".rake", ".gemspec"}},
	{ID: "php", Name: "PHP", Extensions: []string{".php", ".phtml"}},
	{ID: "csharp", Name: "C#", Extensions: []string{".cs"}},
}

func SupportedLanguages() []LanguageInfo {
	result := make([]LanguageInfo, len(supportedLanguages))
	for i, language := range supportedLanguages {
		result[i] = language
		result[i].Extensions = append([]string(nil), language.Extensions...)
	}
	return result
}

func LanguageForPath(path string) (LanguageInfo, bool) {
	ext := strings.ToLower(filepath.Ext(path))
	if ext == "" {
		return LanguageInfo{}, false
	}
	for _, language := range supportedLanguages {
		for _, candidate := range language.Extensions {
			if candidate == ext {
				return LanguageInfo{
					ID:         language.ID,
					Name:       language.Name,
					Extensions: append([]string(nil), language.Extensions...),
				}, true
			}
		}
	}
	return LanguageInfo{}, false
}

func LanguageNames() string {
	names := make([]string, 0, len(supportedLanguages))
	for _, language := range supportedLanguages {
		names = append(names, language.Name)
	}
	return strings.Join(names, ", ")
}

// ValidLanguage reports whether id names a supported source language. The
// wildcard "*" is accepted for rule definitions.
func ValidLanguage(id string) bool {
	if id == "*" || id == "" {
		return true
	}
	for _, language := range supportedLanguages {
		if language.ID == id {
			return true
		}
	}
	return false
}

// Rule describes a risky-call rule. Call supports exact names and '*' wildcards;
// Pattern is a regular expression matched against the normalized call name;
// ArgsPattern is an optional regular expression matched against the call text
// (typically to identify weak algorithms in crypto factories).
type Rule struct {
	Language    string `toml:"language" json:"language"`
	Call        string `toml:"call,omitempty" json:"call,omitempty"`
	Pattern     string `toml:"pattern,omitempty" json:"pattern,omitempty"`
	ArgsPattern string `toml:"args_pattern,omitempty" json:"args_pattern,omitempty"`
	Category    string `toml:"category,omitempty" json:"category,omitempty"`
	Severity    string `toml:"severity,omitempty" json:"severity,omitempty"`
	// Builtin marks rules shipped with Phantm. It is not configurable.
	Builtin bool `toml:"-" json:"-"`
}

type compiledRule struct {
	raw    Rule
	callRE *regexp.Regexp
	patRE  *regexp.Regexp
	argsRE *regexp.Regexp
	exact  string
}

func (r compiledRule) matchesName(name string) bool {
	if r.exact != "" {
		return name == r.exact
	}
	if r.callRE != nil {
		return r.callRE.MatchString(name)
	}
	if r.patRE != nil {
		return r.patRE.MatchString(name)
	}
	return false
}

func (r compiledRule) matches(name, callText string, checkArgs bool) bool {
	if !r.matchesName(name) {
		return false
	}
	if checkArgs && r.argsRE != nil {
		return r.argsRE.MatchString(callText)
	}
	return true
}

// RuleBook holds default, custom, and disabled risky-call rules.
type RuleBook struct {
	rules    map[string][]compiledRule
	disabled map[string][]compiledRule
}

func compileRule(r Rule) (compiledRule, error) {
	if !ValidLanguage(r.Language) {
		return compiledRule{}, fmt.Errorf("unknown language %q", r.Language)
	}
	if strings.TrimSpace(r.Call) == "" && strings.TrimSpace(r.Pattern) == "" {
		return compiledRule{}, fmt.Errorf("rule must define call or pattern")
	}
	if r.Category == "" {
		r.Category = "custom risky call"
	}
	if r.Severity != "" && !ValidSeverity(r.Severity) {
		return compiledRule{}, fmt.Errorf("invalid rule severity %q", r.Severity)
	}
	cr := compiledRule{raw: r}
	if r.Call != "" {
		if strings.ContainsAny(r.Call, "*?") {
			re, err := regexp.Compile("^" + wildcardToRegexp(r.Call) + "$")
			if err != nil {
				return compiledRule{}, fmt.Errorf("invalid rule call %q: %w", r.Call, err)
			}
			cr.callRE = re
		} else {
			cr.exact = r.Call
		}
	}
	if r.Pattern != "" {
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return compiledRule{}, fmt.Errorf("invalid rule pattern %q: %w", r.Pattern, err)
		}
		cr.patRE = re
	}
	if r.ArgsPattern != "" {
		re, err := regexp.Compile(r.ArgsPattern)
		if err != nil {
			return compiledRule{}, fmt.Errorf("invalid rule args_pattern %q: %w", r.ArgsPattern, err)
		}
		cr.argsRE = re
	}
	return cr, nil
}

func wildcardToRegexp(pattern string) string {
	var b strings.Builder
	for _, ch := range pattern {
		switch ch {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(ch)))
		}
	}
	return b.String()
}

var builtinRules = func() []Rule {
	var rules []Rule
	add := func(language, category string, calls ...string) {
		for _, call := range calls {
			rules = append(rules, Rule{Language: language, Call: call, Category: category})
		}
	}
	addPattern := func(language, category, pattern string) {
		rules = append(rules, Rule{Language: language, Pattern: pattern, Category: category})
	}
	addArgs := func(language, category, argsPattern string, calls ...string) {
		for _, call := range calls {
			rules = append(rules, Rule{Language: language, Call: call, ArgsPattern: argsPattern, Category: category})
		}
	}

	// JavaScript and TypeScript share most rules.
	for _, language := range []string{"javascript", "typescript"} {
		add(language, "command execution",
			"child_process.exec", "child_process.execSync", "child_process.spawn",
			"child_process.spawnSync", "child_process.execFile", "child_process.execFileSync",
			"child_process.fork", "child_process.Exec", "eval", "Function", "window.eval",
			"globalThis.eval", "global.eval", "vm.runInContext", "vm.runInNewContext",
			"vm.runInThisContext", "vm.compileFunction", "vm.Script", "module._compile",
			"process.binding", "process.dlopen", "worker_threads.Worker", "child_process",
		)
		add(language, "SSRF",
			"fetch", "axios.get", "axios.post", "axios.put", "axios.delete", "axios.patch",
			"axios.request", "axios", "http.get", "http.request", "https.get", "https.request",
			"request", "got", "superagent.get", "undici.request", "websocket.connect",
			"WebSocket", "node-fetch", "needle.get", "phin", "bent",
		)
		add(language, "deserialization",
			"node-serialize.unserialize", "serialize-javascript.deserialize", "js-yaml.load",
			"js-yaml.safeLoad", "yaml.load", "JSON.parse", "v8.deserialize", "vm.runInNewContext",
			"vm.runInContext", "serialize-to-js.deserialize", "funcster.funcster",
		)
		add(language, "path traversal",
			"fs.rm", "fs.rmSync", "fs.rmdir", "fs.rmdirSync", "fs.unlink", "fs.unlinkSync",
			"fs.writeFile", "fs.writeFileSync", "fs.appendFile", "fs.appendFileSync",
			"fs.readFile", "fs.readFileSync", "fs.createReadStream", "fs.createWriteStream",
			"fs.rename", "fs.renameSync", "fs.copyFile", "fs.copyFileSync", "fs.cp",
			"fs.cpSync", "fs.open", "fs.openSync", "fs.truncate", "fs.truncateSync",
			"fs.chmod", "fs.chmodSync", "fs.chown", "fs.chownSync", "fs.symlink",
			"fs.symlinkSync", "fs.link", "fs.linkSync", "fs.mkdir", "fs.mkdirSync",
			"fs.promises.rm", "fs.promises.rmdir", "fs.promises.unlink", "fs.promises.readFile",
			"fs.promises.writeFile", "fs.promises.appendFile", "fs.promises.rename",
			"fs.promises.copyFile", "fs.promises.cp", "fs.promises.open", "fs.promises.chmod",
			"fs.promises.chown", "fs.promises.mkdir", "fs.promises.readdir", "path.join",
			"path.resolve", "path.normalize", "path.relative", "path.parse",
		)
		add(language, "weak crypto",
			"crypto.createHash", "crypto.createHmac", "crypto.createCipher",
			"crypto.createDecipher", "crypto.createCipheriv", "crypto.createDecipheriv",
			"crypto.createSign", "crypto.createVerify",
		)
		addArgs(language, "weak crypto", `(?i)(?:md5|sha-?1|des|rc4|rc2|ecb)`,
			"crypto.createHash", "crypto.createHmac", "crypto.createCipher",
			"crypto.createDecipher", "crypto.createCipheriv", "crypto.createDecipheriv",
			"crypto.createSign", "crypto.createVerify",
		)
		addPattern(language, "SQL injection", `(?:^|\.)(?:query|raw|execute|exec|prepare)$`)
		add(language, "XSS",
			"document.write", "document.writeln", "innerHTML", "outerHTML",
			"dangerouslySetInnerHTML", "insertAdjacentHTML",
		)
		addPattern(language, "XSS", `(?:^|\.)(?:innerHTML|outerHTML|insertAdjacentHTML)$`)
	}

	add("python", "command execution",
		"os.system", "os.popen", "os.execl", "os.execle", "os.execlp", "os.execlpe",
		"os.execv", "os.execve", "os.execvp", "os.execvpe", "os.spawnl", "os.spawnle",
		"os.spawnlp", "os.spawnlpe", "os.spawnv", "os.spawnve", "os.spawnvp",
		"os.spawnvpe", "os.startfile", "subprocess.run", "subprocess.Popen",
		"subprocess.call", "subprocess.check_call", "subprocess.check_output",
		"subprocess.getoutput", "subprocess.getstatusoutput", "pty.spawn",
		"asyncio.create_subprocess_shell", "asyncio.create_subprocess_exec",
		"eval", "exec", "builtins.eval", "builtins.exec", "compile", "builtins.compile",
		"commands.getoutput", "commands.getstatusoutput", "os.fork", "os.system",
	)
	add("python", "deserialization",
		"pickle.load", "pickle.loads", "cPickle.load", "cPickle.loads", "marshal.load",
		"marshal.loads", "shelve.open", "jsonpickle.decode", "jsonpickle.unpickler.decode",
		"yaml.load", "yaml.unsafe_load", "yaml.full_load", "dill.loads", "dill.load",
		"cloudpickle.loads", "cloudpickle.load", "torch.load", "joblib.load",
		"numpy.load", "numpy.loads", "pandas.read_pickle", "builtins.__import__",
	)
	add("python", "SSRF",
		"requests.get", "requests.post", "requests.put", "requests.delete", "requests.patch",
		"requests.head", "requests.options", "requests.request", "requests.Session",
		"httpx.get", "httpx.post", "httpx.put", "httpx.delete", "httpx.patch", "httpx.head",
		"httpx.options", "httpx.request", "httpx.Client", "httpx.AsyncClient",
		"urllib.request.urlopen", "urllib.urlopen", "urllib.request.Request",
		"aiohttp.ClientSession", "aiohttp.request", "socket.create_connection",
		"http.client.HTTPConnection", "http.client.HTTPSConnection",
		"urllib3.PoolManager.request", "urllib3.request", "pycurl.Curl",
	)
	add("python", "weak crypto",
		"hashlib.md5", "hashlib.sha1", "Crypto.Hash.MD5.new", "Crypto.Hash.SHA1.new",
		"cryptography.hazmat.primitives.hashes.MD5",
		"cryptography.hazmat.primitives.hashes.SHA1",
	)
	addArgs("python", "weak crypto", `(?i)(?:md5|sha-?1|des|rc4|ecb)`,
		"hashlib.new", "cryptography.hazmat.primitives.hashes.Hash",
		"cryptography.hazmat.primitives.ciphers.algorithms.ARC4",
	)
	add("python", "path traversal",
		"os.remove", "os.unlink", "os.rmdir", "os.removedirs", "os.rename",
		"os.replace", "os.open", "os.chmod", "os.chown", "os.symlink", "os.link",
		"shutil.rmtree", "shutil.move", "shutil.copy", "shutil.copyfile",
		"shutil.copy2", "shutil.copytree", "shutil.unpack_archive",
		"pathlib.Path.unlink", "pathlib.Path.rmdir", "pathlib.Path.write_text",
		"pathlib.Path.write_bytes", "pathlib.Path.open", "pathlib.Path.read_text",
		"pathlib.Path.read_bytes", "open", "builtins.open", "io.open",
	)
	addPattern("python", "SQL injection", `(?:^|\.)(?:execute|executemany|executescript|raw)$`)
	add("python", "template injection",
		"flask.render_template_string", "jinja2.Template", "jinja2.Environment.from_string",
		"django.utils.safestring.mark_safe", "mako.template.Template",
		"markupsafe.Markup", "builtins.eval",
	)

	add("java", "command execution",
		"java.lang.Runtime.exec", "java.lang.Runtime.getRuntime.exec",
		"java.lang.ProcessBuilder.start", "java.lang.ProcessBuilder.startPipeline",
		"java.lang.System.load", "java.lang.System.loadLibrary",
		"java.lang.System.setSecurityManager", "java.lang.Class.forName",
		"javax.script.ScriptEngine.eval", "javax.script.ScriptEngineManager",
		"java.lang.Runtime.load", "java.lang.Runtime.loadLibrary",
		"Runtime.exec", "Runtime.getRuntime.exec", "ProcessBuilder.start",
		"System.load", "System.loadLibrary", "Class.forName",
	)
	add("java", "SSRF",
		"java.net.URL.openConnection", "java.net.URL.openStream",
		"java.net.URL.getContent", "java.net.URL.<init>",
		"java.net.HttpURLConnection.connect", "java.net.HttpURLConnection.getInputStream",
		"java.net.HttpURLConnection.getResponseCode", "java.net.HttpURLConnection.getOutputStream",
		"java.net.http.HttpClient.send", "java.net.http.HttpClient.sendAsync",
		"java.net.http.HttpRequest.newBuilder",
		"org.springframework.web.client.RestTemplate.getForObject",
		"org.springframework.web.client.RestTemplate.getForEntity",
		"org.springframework.web.client.RestTemplate.postForObject",
		"org.springframework.web.client.RestTemplate.postForEntity",
		"org.springframework.web.client.RestTemplate.exchange",
		"org.springframework.web.reactive.function.client.WebClient.get",
		"okhttp3.OkHttpClient.newCall", "okhttp3.Request.Builder",
		"URL.openConnection", "URL.openStream", "HttpURLConnection.connect",
		"HttpClient.send", "RestTemplate.getForObject", "RestTemplate.exchange",
	)
	add("java", "deserialization",
		"java.io.ObjectInputStream.readObject", "java.io.ObjectInputStream.readUnshared",
		"java.io.ObjectInputStream.<init>", "java.beans.XMLDecoder.readObject",
		"java.beans.XMLDecoder.<init>", "java.io.ObjectInputStream",
		"com.fasterxml.jackson.databind.ObjectMapper.readValue",
		"com.fasterxml.jackson.databind.ObjectMapper.enableDefaultTyping",
		"com.thoughtworks.xstream.XStream.fromXML", "org.yaml.snakeyaml.Yaml.load",
		"ObjectInputStream.readObject", "ObjectInputStream.readUnshared",
		"ObjectInputStream.<init>", "XMLDecoder.readObject", "ObjectMapper.readValue",
		"XStream.fromXML", "Yaml.load",
	)
	add("java", "path traversal",
		"java.io.File.delete", "java.io.File.deleteOnExit",
		"java.nio.file.Files.delete", "java.nio.file.Files.deleteIfExists",
		"java.nio.file.Files.move", "java.nio.file.Files.copy",
		"java.nio.file.Files.write", "java.nio.file.Files.newInputStream",
		"java.nio.file.Files.newOutputStream", "java.nio.file.Files.newBufferedReader",
		"java.nio.file.Files.newBufferedWriter",
		"java.io.FileInputStream.<init>", "java.io.FileOutputStream.<init>",
		"java.io.FileReader.<init>", "java.io.FileWriter.<init>",
		"java.io.RandomAccessFile.<init>", "File.delete", "File.deleteOnExit",
		"Files.delete", "Files.deleteIfExists", "Files.move", "Files.copy",
		"Files.write", "Files.newInputStream", "Files.newOutputStream",
	)
	add("java", "weak crypto",
		"java.security.MessageDigest.getInstance", "javax.crypto.Cipher.getInstance",
		"java.security.KeyFactory.getInstance", "java.security.SecureRandom",
	)
	addArgs("java", "weak crypto", `(?i)(?:md5|sha-?1|des|3des|rc4|rc2|ecb)`,
		"java.security.MessageDigest.getInstance", "javax.crypto.Cipher.getInstance",
		"java.security.KeyFactory.getInstance",
	)
	addPattern("java", "SQL injection", `(?:^|\.)(?:execute|executeQuery|executeUpdate|executeLargeUpdate|prepareStatement|createNativeQuery|createQuery|findBySql)$`)
	add("java", "template injection",
		"javax.script.ScriptEngine.eval", "freemarker.template.Template.process",
		"org.thymeleaf.TemplateEngine.process",
		"org.springframework.expression.spel.standard.SpelExpressionParser.parseExpression",
		"javax.el.ExpressionFactory.createValueExpression",
	)

	add("ruby", "command execution",
		"system", "exec", "spawn", "Kernel.system", "Kernel.exec", "Kernel.spawn",
		"IO.popen", "Open3.capture2", "Open3.capture2e", "Open3.capture3",
		"Open3.popen2", "Open3.popen2e", "Open3.popen3", "Open3.pipeline",
		"Process.spawn", "Process.exec", "Process.fork", "eval", "Kernel.eval",
		"instance_eval", "class_eval", "module_eval", "binding.eval", "`",
		"Kernel.open", "URI.open", "open-uri.open",
	)
	add("ruby", "deserialization",
		"Marshal.load", "Marshal.restore", "YAML.load", "YAML.unsafe_load",
		"Psych.load", "Psych.unsafe_load", "ERB.new", "JSON.parse",
		"CSV.load", "Ox.load", "Oj.load", "Oj.object_load",
	)
	add("ruby", "SSRF",
		"Net.HTTP.get", "Net.HTTP.post", "Net.HTTP.start", "Net.HTTP.request",
		"Net.HTTP.new", "URI.open", "open-uri.open", "Faraday.get", "Faraday.post",
		"HTTParty.get", "HTTParty.post", "HTTParty.put", "HTTParty.delete",
		"RestClient.get", "RestClient.post", "RestClient.put", "RestClient.delete",
		"Excon.get", "Excon.post", "Typhoeus.get", "Typhoeus.post",
	)
	add("ruby", "path traversal",
		"File.delete", "File.unlink", "File.rename", "File.write", "File.open",
		"FileUtils.rm_rf", "FileUtils.rm_r", "FileUtils.rm", "FileUtils.cp",
		"FileUtils.mv", "FileUtils.cp_r", "FileUtils.mkdir_p", "Dir.rmdir",
		"Dir.delete", "Dir.mkdir", "Pathname.unlink", "Pathname.rmtree",
		"Pathname.write", "Pathname.read", "Pathname.open",
	)
	add("ruby", "weak crypto",
		"Digest.MD5.hexdigest", "Digest.MD5.digest", "Digest.MD5.new",
		"Digest.SHA1.hexdigest", "Digest.SHA1.digest", "Digest.SHA1.new",
		"Digest.MD5.hexdigest!", "Digest.SHA1.hexdigest!", "OpenSSL.Digest.new",
		"Digest::MD5.hexdigest", "Digest::MD5.digest", "Digest::MD5.new",
		"Digest::SHA1.hexdigest", "Digest::SHA1.digest", "Digest::SHA1.new",
	)
	addArgs("ruby", "weak crypto", `(?i)(?:md5|sha-?1|des|rc4|ecb)`, "OpenSSL.Digest.new")
	addPattern("ruby", "SQL injection", `(?:^|\.)(?:execute|exec_query|find_by_sql|select_all|select_values|execute_sql)$`)

	add("php", "command execution",
		"system", "exec", "shell_exec", "passthru", "popen", "proc_open",
		"pcntl_exec", "pcntl_fork", "eval", "assert", "preg_replace", "`",
		"create_function",
	)
	add("php", "deserialization",
		"unserialize", "igbinary_unserialize", "yaml_parse", "yaml_parse_file",
		"Yaml.parse", "Yaml.parseFile", "unserialize_callback_func",
		"simplexml_load_file", "simplexml_load_string",
	)
	add("php", "SSRF",
		"curl_exec", "curl_multi_exec", "fsockopen", "pfsockopen",
		"stream_socket_client", "file_get_contents", "fopen", "readfile",
		"copy", "mail", "get_headers", "file", "SoapClient", "guzzlehttp.get",
		"guzzlehttp.request", "Requests.request",
	)
	add("php", "path traversal",
		"file_put_contents", "unlink", "rmdir", "rename", "move_uploaded_file",
		"chmod", "chown", "mkdir", "scandir", "glob", "opendir", "fopen",
		"readfile", "file", "copy", "include", "include_once", "require",
		"require_once", "->unlink", "->delete", "->write", "->put",
		"->query", "->exec", "->execute",
	)
	add("php", "weak crypto",
		"md5", "sha1", "md5_file", "sha1_file", "crypt", "password_hash",
		"hash_pbkdf2",
	)
	addArgs("php", "weak crypto", `(?i)(?:md5|sha-?1|des|rc4|rc2|ecb)`,
		"hash", "hash_file", "hash_hmac", "openssl_encrypt", "openssl_decrypt")
	add("php", "SQL injection",
		"mysqli_query", "mysqli_multi_query", "mysqli_real_query",
		"pg_query", "pg_send_query", "pg_query_params", "mysql_query",
		"sqlite_query", "sqlite_exec", "->query", "->exec", "->execute",
		"->multi_query", "->prepare", "->raw", "DB::select", "DB::selectOne",
		"DB::statement", "DB::raw", "DB::insert", "DB::update", "DB::delete",
		"PDO::query", "PDO::exec", "PDO::prepare",
	)
	add("php", "template injection",
		"eval", "create_function", "assert", "twig.Twig_Environment.createTemplate",
		"Twig.Environment.createTemplate", "Smarty.fetch", "Smarty.display",
	)

	add("csharp", "command execution",
		"System.Diagnostics.Process.Start", "System.Diagnostics.Process.StartInfo",
		"System.Diagnostics.ProcessStartInfo.FileName",
		"System.Reflection.Assembly.Load", "System.Reflection.Assembly.LoadFile",
		"System.Reflection.Assembly.LoadFrom", "System.Reflection.Assembly.LoadWithPartialName",
		"System.Type.GetType", "System.Activator.CreateInstance",
		"System.CodeDom.Compiler.CompilerParameters", "Microsoft.CSharp.CSharpCodeProvider",
		"Microsoft.CodeAnalysis.CSharp.Scripting.CSharpScript.EvaluateAsync",
		"Process.Start", "Assembly.Load", "Assembly.LoadFile", "Assembly.LoadFrom",
		"Type.GetType", "Activator.CreateInstance", "CSharpScript.EvaluateAsync",
	)
	add("csharp", "deserialization",
		"System.Runtime.Serialization.Formatters.Binary.BinaryFormatter.Deserialize",
		"System.Runtime.Serialization.Formatters.Binary.BinaryFormatter.UnsafeDeserialize",
		"System.Runtime.Serialization.Formatters.Binary.BinaryFormatter.<init>",
		"System.Web.Script.Serialization.JavaScriptSerializer.Deserialize",
		"System.Xml.Serialization.XmlSerializer.Deserialize",
		"System.Runtime.Serialization.NetDataContractSerializer.Deserialize",
		"System.Web.UI.LosFormatter.Deserialize",
		"System.Runtime.Serialization.Formatters.Soap.SoapFormatter.Deserialize",
		"System.Runtime.Serialization.DataContractSerializer.ReadObject",
		"System.Data.DataSet.ReadXml", "System.Data.DataSet.ReadXmlSchema",
		"System.Web.UI.ObjectStateFormatter.Deserialize",
		"System.Xaml.XamlReader.Load",
		"BinaryFormatter.Deserialize", "BinaryFormatter.UnsafeDeserialize",
		"BinaryFormatter.<init>", "JavaScriptSerializer.Deserialize",
		"XmlSerializer.Deserialize", "NetDataContractSerializer.Deserialize",
		"LosFormatter.Deserialize", "SoapFormatter.Deserialize",
		"DataContractSerializer.ReadObject", "DataSet.ReadXml",
		"ObjectStateFormatter.Deserialize", "XamlReader.Load",
	)
	add("csharp", "SSRF",
		"System.Net.Http.HttpClient.GetAsync", "System.Net.Http.HttpClient.GetStringAsync",
		"System.Net.Http.HttpClient.GetByteArrayAsync", "System.Net.Http.HttpClient.GetStreamAsync",
		"System.Net.Http.HttpClient.PostAsync", "System.Net.Http.HttpClient.PutAsync",
		"System.Net.Http.HttpClient.DeleteAsync", "System.Net.Http.HttpClient.PatchAsync",
		"System.Net.Http.HttpClient.SendAsync", "System.Net.Http.HttpClient.Send",
		"System.Net.WebClient.DownloadString", "System.Net.WebClient.DownloadStringAsync",
		"System.Net.WebClient.DownloadData", "System.Net.WebClient.DownloadDataAsync",
		"System.Net.WebClient.DownloadFile", "System.Net.WebClient.DownloadFileAsync",
		"System.Net.WebClient.UploadString", "System.Net.WebClient.UploadData",
		"System.Net.WebClient.UploadValues", "System.Net.WebRequest.Create",
		"System.Net.HttpWebRequest.GetResponse", "System.Net.HttpWebRequest.GetResponseAsync",
		"RestSharp.RestClient.Execute", "RestSharp.RestClient.ExecuteAsync",
		"HttpClient.GetAsync", "HttpClient.GetStringAsync", "HttpClient.PostAsync",
		"HttpClient.SendAsync", "WebClient.DownloadString", "WebClient.DownloadFile",
		"WebRequest.Create", "HttpWebRequest.GetResponse", "RestClient.Execute",
	)
	add("csharp", "path traversal",
		"System.IO.File.Delete", "System.IO.File.ReadAllText", "System.IO.File.ReadAllBytes",
		"System.IO.File.ReadAllLines", "System.IO.File.WriteAllText",
		"System.IO.File.WriteAllBytes", "System.IO.File.WriteAllLines",
		"System.IO.File.AppendAllText", "System.IO.File.Open", "System.IO.File.OpenRead",
		"System.IO.File.OpenWrite", "System.IO.File.Copy", "System.IO.File.Move",
		"System.IO.Directory.Delete", "System.IO.Directory.CreateDirectory",
		"System.IO.Directory.Move", "System.IO.Directory.EnumerateFiles",
		"System.IO.Directory.GetFiles", "System.IO.FileInfo.Delete",
		"System.IO.FileInfo.CopyTo", "System.IO.FileInfo.MoveTo",
		"System.IO.FileInfo.Open", "System.IO.FileInfo.OpenRead",
		"System.IO.FileInfo.OpenWrite", "System.IO.FileStream.<init>",
		"System.IO.StreamReader.<init>", "System.IO.StreamWriter.<init>",
		"File.Delete", "File.ReadAllText", "File.ReadAllBytes", "File.WriteAllText",
		"File.WriteAllBytes", "File.Open", "File.Copy", "File.Move",
		"Directory.Delete", "Directory.CreateDirectory", "FileInfo.Delete",
	)
	add("csharp", "weak crypto",
		"System.Security.Cryptography.MD5.Create", "System.Security.Cryptography.MD5.HashData",
		"System.Security.Cryptography.SHA1.Create", "System.Security.Cryptography.SHA1.HashData",
		"System.Security.Cryptography.DES.Create", "System.Security.Cryptography.TripleDES.Create",
		"System.Security.Cryptography.RC2.Create",
		"System.Security.Cryptography.MD5CryptoServiceProvider",
		"System.Security.Cryptography.SHA1CryptoServiceProvider",
		"System.Security.Cryptography.SHA1Managed", "MD5.Create", "SHA1.Create",
		"DES.Create", "TripleDES.Create", "RC2.Create", "MD5CryptoServiceProvider",
		"SHA1CryptoServiceProvider", "SHA1Managed",
	)
	addPattern("csharp", "SQL injection", `(?:^|\.)(?:ExecuteReader|ExecuteNonQuery|ExecuteScalar|ExecuteXmlReader|Execute|Query)$`)
	add("csharp", "template injection",
		"System.CodeDom.Compiler.TempFileCollection",
		"System.Web.UI.ObjectStateFormatter.Deserialize",
		"System.Xaml.XamlReader.Load", "ObjectStateFormatter.Deserialize",
		"XamlReader.Load",
	)

	return rules
}()

var defaultCompiledRules = compileRuleSet(builtinRules)

func compileRuleSet(rules []Rule) map[string][]compiledRule {
	out := make(map[string][]compiledRule)
	for _, rule := range rules {
		compiled, err := compileRule(rule)
		if err != nil {
			panic(err)
		}
		compiled.raw.Builtin = true
		language := rule.Language
		if language == "" {
			language = "*"
		}
		out[language] = append(out[language], compiled)
	}
	return out
}

// NewRuleBook builds a RuleBook from the default rules plus custom rules and
// disabled call names ("language:call" or "call").
func NewRuleBook(custom []Rule, disabled []string) (*RuleBook, error) {
	book := &RuleBook{
		rules:    make(map[string][]compiledRule),
		disabled: make(map[string][]compiledRule),
	}
	for key, list := range defaultCompiledRules {
		book.rules[key] = append(book.rules[key], list...)
	}
	for _, rule := range custom {
		if rule.Language == "" {
			rule.Language = "*"
		}
		if rule.Category == "" {
			rule.Category = "custom risky call"
		}
		compiled, err := compileRule(rule)
		if err != nil {
			return nil, err
		}
		book.rules[rule.Language] = append(book.rules[rule.Language], compiled)
	}
	for _, entry := range disabled {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		language := "*"
		call := entry
		if idx := strings.Index(entry, ":"); idx > 0 {
			candidate := entry[:idx]
			if ValidLanguage(candidate) {
				language = candidate
				call = entry[idx+1:]
			}
		}
		call = strings.TrimSpace(call)
		if call == "" {
			continue
		}
		compiled, err := compileRule(Rule{Language: language, Call: call})
		if err != nil {
			return nil, err
		}
		book.disabled[language] = append(book.disabled[language], compiled)
	}
	return book, nil
}

var defaultRuleBook = func() *RuleBook {
	book, err := NewRuleBook(nil, nil)
	if err != nil {
		panic(err)
	}
	return book
}()

func (b *RuleBook) isDisabled(language, name string) bool {
	if b == nil {
		return false
	}
	for _, compiled := range b.disabled[language] {
		if compiled.matchesName(name) {
			return true
		}
	}
	for _, compiled := range b.disabled["*"] {
		if compiled.matchesName(name) {
			return true
		}
	}
	return false
}

func (b *RuleBook) matchTargets(language, name string) []string {
	switch language {
	case "php":
		trimmed := strings.TrimPrefix(strings.TrimSpace(name), "\\")
		if trimmed != name {
			return []string{trimmed, name}
		}
		return []string{name}
	case "ruby":
		trimmed := strings.ReplaceAll(name, "::", ".")
		if trimmed != name {
			return []string{name, trimmed}
		}
		return []string{name}
	default:
		return []string{name}
	}
}

// MatchCall reports whether a normalized call matches a rule. When checkArgs
// is true, callText is tested against any args_pattern on the rule. It returns
// the matched category when matched.
func (b *RuleBook) MatchCall(language, name, callText string, checkArgs bool) (bool, string) {
	if b == nil {
		b = defaultRuleBook
	}
	for _, target := range b.matchTargets(language, name) {
		if b.isDisabled(language, target) {
			return false, ""
		}
		if language == "go" && IsRiskyCall(target) {
			return true, "risky call"
		}
		for _, compiled := range b.rules[language] {
			if compiled.matches(target, callText, checkArgs) {
				return true, compiled.raw.Category
			}
		}
		for _, compiled := range b.rules["*"] {
			if compiled.matches(target, callText, checkArgs) {
				return true, compiled.raw.Category
			}
		}
	}
	return false, ""
}

// RuleFor returns the matched rule metadata for a call, if any.
func (b *RuleBook) RuleFor(language, name, callText string, checkArgs bool) (Rule, bool) {
	if b == nil {
		b = defaultRuleBook
	}
	for _, target := range b.matchTargets(language, name) {
		if b.isDisabled(language, target) {
			return Rule{}, false
		}
		if language == "go" && IsRiskyCall(target) {
			return Rule{Language: language, Category: "risky call"}, true
		}
		for _, compiled := range b.rules[language] {
			if compiled.matches(target, callText, checkArgs) {
				return compiled.raw, true
			}
		}
		for _, compiled := range b.rules["*"] {
			if compiled.matches(target, callText, checkArgs) {
				return compiled.raw, true
			}
		}
	}
	return Rule{}, false
}

// IsRiskyCallFor reports whether a normalized call name is a risky sink in a language.
func (b *RuleBook) IsRiskyCallFor(language, fullName string) bool {
	matched, _ := b.MatchCall(language, fullName, "", false)
	return matched
}

// IsRiskyCallFor reports whether a normalized call name is a risky sink in a language
// according to the built-in rule set.
func IsRiskyCallFor(language, fullName string) bool {
	return defaultRuleBook.IsRiskyCallFor(language, fullName)
}

// MatchCallFor reports whether callText matches a default rule.
func MatchCallFor(language, fullName, callText string) bool {
	matched, _ := defaultRuleBook.MatchCall(language, fullName, callText, true)
	return matched
}

var extraPatterns = map[string][]*regexp.Regexp{
	"javascript": {
		regexp.MustCompile(`(?m)\b(?:innerHTML|outerHTML)\s*=`),
		regexp.MustCompile(`\.insertAdjacentHTML\s*\(`),
		regexp.MustCompile(`\bdangerouslySetInnerHTML\b`),
	},
	"typescript": {
		regexp.MustCompile(`(?m)\b(?:innerHTML|outerHTML)\s*=`),
		regexp.MustCompile(`\.insertAdjacentHTML\s*\(`),
		regexp.MustCompile(`\bdangerouslySetInnerHTML\b`),
	},
	"ruby": {
		regexp.MustCompile("`[^`\\n]+`"),
		regexp.MustCompile(`\b%x[\(\[\{<]`),
	},
	"php": {
		regexp.MustCompile("`[^`\\n]+`"),
		regexp.MustCompile(`(?m)^[ \t]*(?:include|require)(?:_once)?\s*\(?\s*\$`),
	},
}

// ExtraPatternsFor returns legacy non-call risky patterns for a language.
func ExtraPatternsFor(language string) []*regexp.Regexp {
	return extraPatterns[language]
}

// RuleSummaries returns the built-in rules grouped by language and category
// for documentation and diagnostics.
func RuleSummaries() map[string][]Rule {
	result := make(map[string][]Rule)
	for _, rule := range builtinRules {
		result[rule.Language] = append(result[rule.Language], rule)
	}
	for language := range result {
		sort.SliceStable(result[language], func(i, j int) bool {
			if result[language][i].Category != result[language][j].Category {
				return result[language][i].Category < result[language][j].Category
			}
			return result[language][i].Call+result[language][i].Pattern < result[language][j].Call+result[language][j].Pattern
		})
	}
	return result
}
