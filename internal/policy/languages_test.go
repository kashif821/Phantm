package policy

import "testing"

func TestLanguageForPath(t *testing.T) {
	cases := []struct {
		path string
		id   string
		ok   bool
	}{
		{"main.go", "go", true},
		{"src/app.PY", "python", true},
		{"web/app.tsx", "typescript", true},
		{"web/app.mjs", "javascript", true},
		{"Main.java", "java", true},
		{"script.rb", "ruby", true},
		{"index.php", "php", true},
		{"Program.cs", "csharp", true},
		{"README.md", "", false},
		{"Makefile", "", false},
	}
	for _, tc := range cases {
		language, ok := LanguageForPath(tc.path)
		if ok != tc.ok || language.ID != tc.id {
			t.Errorf("LanguageForPath(%q) = (%q, %v), want (%q, %v)", tc.path, language.ID, ok, tc.id, tc.ok)
		}
	}
}

func TestIsRiskyCallFor(t *testing.T) {
	cases := []struct {
		language string
		name     string
		want     bool
	}{
		{"go", "os/exec.Command", true},
		{"go", "exec.Command", false},
		{"python", "os.system", true},
		{"python", "subprocess.Popen", true},
		{"python", "print", false},
		{"javascript", "child_process.exec", true},
		{"javascript", "eval", true},
		{"javascript", "console.log", false},
		{"java", "java.lang.Runtime.getRuntime.exec", true},
		{"java", "System.out.println", false},
		{"ruby", "Kernel.system", true},
		{"ruby", "puts", false},
		{"php", "shell_exec", true},
		{"php", "htmlspecialchars", false},
		{"csharp", "System.Diagnostics.Process.Start", true},
		{"csharp", "Console.WriteLine", false},
		{"unknown", "eval", false},
	}
	for _, tc := range cases {
		if got := IsRiskyCallFor(tc.language, tc.name); got != tc.want {
			t.Errorf("IsRiskyCallFor(%q, %q) = %v, want %v", tc.language, tc.name, got, tc.want)
		}
	}
}
