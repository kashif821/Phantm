package policy

import (
	"path/filepath"
	"regexp"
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

// SupportedLanguages returns the languages whose source files Phantm scans.
func SupportedLanguages() []LanguageInfo {
	result := make([]LanguageInfo, len(supportedLanguages))
	for i, language := range supportedLanguages {
		result[i] = language
		result[i].Extensions = append([]string(nil), language.Extensions...)
	}
	return result
}

// LanguageForPath returns the language for a source path based on its extension.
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

// LanguageNames returns a human-readable list such as "Go, JavaScript, ...".
func LanguageNames() string {
	names := make([]string, 0, len(supportedLanguages))
	for _, language := range supportedLanguages {
		names = append(names, language.Name)
	}
	return strings.Join(names, ", ")
}

type languageRuleSet struct {
	calls       map[string]struct{}
	suffixMatch bool
	patterns    []*regexp.Regexp
}

func newRuleSet(calls []string, suffixMatch bool, patterns ...string) *languageRuleSet {
	set := &languageRuleSet{
		calls:       make(map[string]struct{}, len(calls)),
		suffixMatch: suffixMatch,
	}
	for _, call := range calls {
		set.calls[call] = struct{}{}
	}
	for _, pattern := range patterns {
		set.patterns = append(set.patterns, regexp.MustCompile(pattern))
	}
	return set
}

var multiLanguageRules = func() map[string]*languageRuleSet {
	jsCalls := []string{
		"child_process.exec",
		"child_process.execSync",
		"child_process.spawn",
		"child_process.spawnSync",
		"child_process.execFile",
		"child_process.execFileSync",
		"child_process.fork",
		"vm.runInContext",
		"vm.runInNewContext",
		"vm.runInThisContext",
		"vm.compileFunction",
		"vm.Script",
		"eval",
		"Function",
		"window.eval",
		"globalThis.eval",
		"global.eval",
		"fetch",
		"axios.get",
		"axios.post",
		"axios.put",
		"axios.delete",
		"axios.patch",
		"axios.request",
		"http.get",
		"http.request",
		"https.get",
		"https.request",
		"fs.rm",
		"fs.rmSync",
		"fs.unlink",
		"fs.unlinkSync",
		"fs.rmdir",
		"fs.rmdirSync",
		"document.write",
		"document.writeln",
	}
	jsPatterns := []string{
		`(?m)\b(?:innerHTML|outerHTML)\s*=`,
		`\.insertAdjacentHTML\s*\(`,
		`\bdangerouslySetInnerHTML\b`,
	}
	jsRules := newRuleSet(jsCalls, false, jsPatterns...)

	pythonCalls := []string{
		"os.system",
		"os.popen",
		"os.execl",
		"os.execle",
		"os.execlp",
		"os.execlpe",
		"os.execv",
		"os.execve",
		"os.execvp",
		"os.execvpe",
		"subprocess.run",
		"subprocess.Popen",
		"subprocess.call",
		"subprocess.check_call",
		"subprocess.check_output",
		"subprocess.getoutput",
		"subprocess.getstatusoutput",
		"pty.spawn",
		"asyncio.create_subprocess_shell",
		"asyncio.create_subprocess_exec",
		"eval",
		"exec",
		"builtins.eval",
		"builtins.exec",
		"pickle.load",
		"pickle.loads",
		"cPickle.load",
		"cPickle.loads",
		"marshal.loads",
		"shelve.open",
		"jsonpickle.decode",
		"yaml.load",
		"yaml.unsafe_load",
		"yaml.full_load",
		"requests.get",
		"requests.post",
		"requests.put",
		"requests.delete",
		"requests.patch",
		"requests.request",
		"requests.Session",
		"httpx.get",
		"httpx.post",
		"httpx.put",
		"httpx.delete",
		"httpx.patch",
		"httpx.request",
		"httpx.Client",
		"urllib.request.urlopen",
		"urllib.urlopen",
		"socket.create_connection",
		"hashlib.md5",
		"hashlib.sha1",
		"flask.render_template_string",
		"jinja2.Template",
		"django.utils.safestring.mark_safe",
	}

	javaCalls := []string{
		"Runtime.getRuntime.exec",
		"Runtime.exec",
		"exec",
		"eval",
		"readObject",
		"openConnection",
		"ProcessBuilder",
		"System.load",
		"System.loadLibrary",
		"Class.forName",
		"ObjectInputStream.readObject",
		"XMLDecoder.readObject",
		"ScriptEngine.eval",
		"MessageDigest.getInstance",
		"Cipher.getInstance",
		"URL.openConnection",
		"HttpURLConnection.connect",
		"HttpClient.send",
		"HttpClient.sendAsync",
		"RestTemplate.getForObject",
		"RestTemplate.getForEntity",
		"RestTemplate.postForObject",
		"RestTemplate.postForEntity",
		"RestTemplate.exchange",
		"Files.delete",
		"Files.deleteIfExists",
		"File.delete",
		"File.deleteOnExit",
	}

	rubyCalls := []string{
		"system",
		"exec",
		"spawn",
		"Kernel.system",
		"Kernel.exec",
		"Kernel.spawn",
		"IO.popen",
		"Open3.capture2",
		"Open3.capture2e",
		"Open3.capture3",
		"Open3.popen2",
		"Open3.popen2e",
		"Open3.popen3",
		"eval",
		"Kernel.eval",
		"instance_eval",
		"class_eval",
		"module_eval",
		"Marshal.load",
		"YAML.load",
		"Psych.load",
		"ERB.new",
		"Net.HTTP.get",
		"Net.HTTP.post",
		"Net.HTTP.start",
		"URI.open",
		"FileUtils.rm_rf",
		"FileUtils.rm_r",
	}
	rubyPatterns := []string{
		"`[^`\\n]+`",
		`\b%x[\(\[\{<]`,
	}

	phpCalls := []string{
		"system",
		"exec",
		"shell_exec",
		"passthru",
		"popen",
		"proc_open",
		"pcntl_exec",
		"eval",
		"assert",
		"unserialize",
		"file_get_contents",
		"file_put_contents",
		"fopen",
		"readfile",
		"curl_exec",
		"curl_multi_exec",
		"fsockopen",
		"stream_socket_client",
		"mail",
	}
	phpPatterns := []string{
		"`[^`\\n]+`",
		`(?m)^[ \t]*(?:include|require)(?:_once)?\s*\(?\s*\$`,
	}

	csharpCalls := []string{
		"Process.Start",
		"Assembly.Load",
		"Assembly.LoadFile",
		"Assembly.LoadFrom",
		"Assembly.LoadWithPartialName",
		"BinaryFormatter.Deserialize",
		"Deserialize",
		"JavaScriptSerializer.Deserialize",
		"Type.GetType",
		"Activator.CreateInstance",
		"HttpClient.GetAsync",
		"HttpClient.GetStringAsync",
		"HttpClient.GetByteArrayAsync",
		"HttpClient.GetStreamAsync",
		"HttpClient.PostAsync",
		"HttpClient.PutAsync",
		"HttpClient.DeleteAsync",
		"HttpClient.PatchAsync",
		"HttpClient.SendAsync",
		"GetAsync",
		"GetStringAsync",
		"GetByteArrayAsync",
		"GetStreamAsync",
		"PostAsync",
		"PutAsync",
		"DeleteAsync",
		"PatchAsync",
		"SendAsync",
		"DownloadString",
		"DownloadData",
		"DownloadFile",
		"UploadString",
		"UploadData",
		"UploadValues",
		"WebClient.DownloadString",
		"WebClient.DownloadStringAsync",
		"WebClient.DownloadData",
		"WebClient.DownloadFile",
		"WebClient.UploadString",
		"WebClient.UploadData",
		"WebClient.UploadValues",
		"File.Delete",
		"Directory.Delete",
		"CSharpScript.EvaluateAsync",
	}

	return map[string]*languageRuleSet{
		"javascript": jsRules,
		"typescript": jsRules,
		"python":     newRuleSet(pythonCalls, false),
		"java":       newRuleSet(javaCalls, true),
		"ruby":       newRuleSet(rubyCalls, false, rubyPatterns...),
		"php":        newRuleSet(phpCalls, false, phpPatterns...),
		"csharp":     newRuleSet(csharpCalls, true),
	}
}()

// IsRiskyCallFor reports whether a normalized call name is a risky sink in a language.
func IsRiskyCallFor(language, fullName string) bool {
	if language == "go" {
		return IsRiskyCall(fullName)
	}
	rules, ok := multiLanguageRules[language]
	if !ok || fullName == "" {
		return false
	}
	if _, ok := rules.calls[fullName]; ok {
		return true
	}
	if !rules.suffixMatch {
		return false
	}
	parts := strings.Split(fullName, ".")
	for i := 1; i < len(parts); i++ {
		if _, ok := rules.calls[strings.Join(parts[i:], ".")]; ok {
			return true
		}
	}
	return false
}

// ExtraPatternsFor returns non-call risky patterns for a language.
func ExtraPatternsFor(language string) []*regexp.Regexp {
	rules, ok := multiLanguageRules[language]
	if !ok {
		return nil
	}
	return rules.patterns
}
