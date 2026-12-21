package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testHome(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	return dir
}

func TestEnsureHomeCreatesPrivateFiles(t *testing.T) {
	home := testHome(t)
	if err := EnsureHome(); err != nil {
		t.Fatalf("EnsureHome: %v", err)
	}
	dir := filepath.Join(home, ".phantm")
	assertMode(t, dir, 0o700)
	assertMode(t, filepath.Join(dir, ".env"), 0o600)
	assertMode(t, filepath.Join(dir, "config.toml"), 0o600)

	content, err := os.ReadFile(filepath.Join(dir, "config.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), DefaultModel) {
		t.Fatalf("default config missing model: %q", content)
	}
	if err := EnsureHome(); err != nil {
		t.Fatalf("second EnsureHome: %v", err)
	}
}

func TestEnsureHomeRejectsSymlinkDirectory(t *testing.T) {
	home := testHome(t)
	target := filepath.Join(home, "real")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(home, ".phantm")); err != nil {
		t.Fatal(err)
	}
	if err := EnsureHome(); !errors.Is(err, ErrSymlink) {
		t.Fatalf("expected symlink error, got %v", err)
	}
}

func TestReadEnvFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	content := "\ufeff# comment\nNVIDIA_NIM_API_KEY=\"secret value\"\nexport PLAIN=yes\nexport SINGLE='single'\nINLINE=value # trailing\nmalformed\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	values, err := ReadEnvFile(path)
	if err != nil {
		t.Fatalf("ReadEnvFile: %v", err)
	}
	want := map[string]string{
		"NVIDIA_NIM_API_KEY": "secret value",
		"PLAIN":              "yes",
		"SINGLE":             "single",
		"INLINE":             "value",
	}
	for key, expected := range want {
		if values[key] != expected {
			t.Errorf("%s = %q, want %q", key, values[key], expected)
		}
	}
	if _, ok := values["malformed"]; ok {
		t.Errorf("malformed line was parsed")
	}
}

func TestReadEnvFileMissingIsEmpty(t *testing.T) {
	values, err := ReadEnvFile(filepath.Join(t.TempDir(), "missing"))
	if err != nil {
		t.Fatalf("ReadEnvFile: %v", err)
	}
	if len(values) != 0 {
		t.Fatalf("expected empty map, got %v", values)
	}
}

func TestSettingsPrecedenceAndFlattening(t *testing.T) {
	home := testHome(t)
	dir := filepath.Join(home, ".phantm")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.toml")
	envPath := filepath.Join(dir, ".env")

	config := "default_model = \"from-toml\"\nvirus_total = \"ignored\"\n[cache]\nvirustotal_ttl_hours = 12\n"
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envPath, []byte("PHANTM_DEFAULT_MODEL=from-dotenv\nPHANTM_SHOULD_NOT_EXIST=oops\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	settings, err := load(configPath, envPath, []string{
		"PHANTM_CACHE_VIRUSTOTAL_TTL_HOURS=6",
		"PHANTM_VIRUSTOTAL_API_KEY=vt-secret",
		"UNRELATED=value",
	})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if settings.DefaultModel != "from-dotenv" {
		t.Errorf("default model = %q", settings.DefaultModel)
	}
	if settings.CacheVirusTotalTTLHours != 6 {
		t.Errorf("vt ttl = %d", settings.CacheVirusTotalTTLHours)
	}
	if settings.CacheAbuseIPDBTTLHours != 48 || settings.CacheNVDTTLDays != 7 {
		t.Errorf("defaults changed: %+v", settings)
	}
	if settings.VirusTotalAPIKey.Reveal() != "vt-secret" {
		t.Errorf("secret not loaded")
	}
}

func TestSettingsRejectDeepNesting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	var parts []string
	for i := 0; i < 12; i++ {
		parts = append(parts, fmt.Sprintf("a%d", i))
	}
	content := fmt.Sprintf("[%s]\nvalue = 1\n", strings.Join(parts, "."))
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadTOML(path); err == nil || !strings.Contains(err.Error(), "too deep") {
		t.Fatalf("expected nesting error, got %v", err)
	}
}

func TestSettingsRejectWrongTypes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte("cache_virustotal_ttl_hours = \"nope\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadTOML(path); err != nil {
		t.Fatal(err)
	}
	settings := Defaults()
	if err := settings.apply("cache_virustotal_ttl_hours", "nope"); err == nil {
		t.Fatal("expected integer error")
	}
}

func TestSecretsAreRedacted(t *testing.T) {
	var secret Secret
	if secret.String() != "[UNSET]" {
		t.Fatalf("unset secret = %q", secret.String())
	}
	secret = "super-secret-value"
	if secret.String() != "********" {
		t.Fatalf("set secret = %q", secret.String())
	}
	settings := Defaults()
	settings.VirusTotalAPIKey = secret
	formatted := fmt.Sprintf("%v %#v", settings, settings)
	if strings.Contains(formatted, "super-secret-value") {
		t.Fatalf("formatted settings leaked secret: %s", formatted)
	}
}

func TestSetConfigValueWritesAndAccumulates(t *testing.T) {
	testHome(t)
	if err := EnsureHome(); err != nil {
		t.Fatal(err)
	}
	if err := SetConfigValue("default_model", "nvidia_nim/meta/llama-3.1-70b-instruct"); err != nil {
		t.Fatalf("set model: %v", err)
	}
	if err := SetConfigValue("cache_virustotal_ttl_hours", "48"); err != nil {
		t.Fatalf("set ttl: %v", err)
	}
	if err := SetConfigValue("cache_abuseipdb_ttl_hours", "96"); err != nil {
		t.Fatalf("set ttl: %v", err)
	}

	path, _ := ConfigFile()
	assertMode(t, path, 0o600)
	doc, err := readConfigMap(path)
	if err != nil {
		t.Fatal(err)
	}
	if doc["default_model"] != "nvidia_nim/meta/llama-3.1-70b-instruct" {
		t.Errorf("model = %v", doc["default_model"])
	}
	if doc["cache_virustotal_ttl_hours"] != int64(48) {
		t.Errorf("vt ttl = %#v", doc["cache_virustotal_ttl_hours"])
	}
	if doc["cache_abuseipdb_ttl_hours"] != int64(96) {
		t.Errorf("abuse ttl = %#v", doc["cache_abuseipdb_ttl_hours"])
	}
}

func TestSetConfigValueRejectsDisallowedKeys(t *testing.T) {
	testHome(t)
	if err := EnsureHome(); err != nil {
		t.Fatal(err)
	}
	err := SetConfigValue("system.malicious_flag", "true")
	if !errors.Is(err, ErrDisallowedKey) {
		t.Fatalf("expected disallowed key error, got %v", err)
	}
}

func TestSetConfigValueRejectsTableCollision(t *testing.T) {
	testHome(t)
	if err := EnsureHome(); err != nil {
		t.Fatal(err)
	}
	path, _ := ConfigFile()
	if err := os.WriteFile(path, []byte("[default_model]\nx = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SetConfigValue("default_model", "value"); err == nil || !strings.Contains(err.Error(), "table") {
		t.Fatalf("expected table collision, got %v", err)
	}
}

func TestSetConfigValueRejectsSymlink(t *testing.T) {
	home := testHome(t)
	dir := filepath.Join(home, ".phantm")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(home, "real.toml")
	if err := os.WriteFile(real, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(dir, "config.toml")); err != nil {
		t.Fatal(err)
	}
	if err := SetConfigValue("default_model", "x"); !errors.Is(err, ErrSymlink) {
		t.Fatalf("expected symlink error, got %v", err)
	}
}

func TestCoerceValue(t *testing.T) {
	cases := []struct {
		in   string
		want any
	}{
		{"true", true}, {"yes", true}, {"false", false}, {"no", false},
		{"none", nil}, {"null", nil}, {"42", int64(42)}, {"1.5", 1.5}, {"text", "text"},
	}
	for _, tc := range cases {
		if got := coerceValue(tc.in); got != tc.want {
			t.Errorf("coerceValue(%q) = %#v, want %#v", tc.in, got, tc.want)
		}
	}
}

func TestConfigCommands(t *testing.T) {
	testHome(t)
	if err := EnsureHome(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PHANTM_VIRUSTOTAL_API_KEY", "very-secret-key")

	var out bytes.Buffer
	cmd := NewCommand(&out)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs([]string{"show"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("show: %v", err)
	}
	output := out.String()
	if !strings.Contains(output, "default_model") || !strings.Contains(output, "********") {
		t.Errorf("unexpected show output: %s", output)
	}
	if strings.Contains(output, "very-secret-key") {
		t.Errorf("show leaked secret: %s", output)
	}

	out.Reset()
	cmd = NewCommand(&out)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs([]string{"set", "cache_virustotal_ttl_hours", "12"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("set: %v", err)
	}
	if !strings.Contains(out.String(), "Set cache_virustotal_ttl_hours = 12") {
		t.Errorf("unexpected set output: %s", out.String())
	}

	cmd = NewCommand(&bytes.Buffer{})
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs([]string{"set", "unknown_key", "x"})
	if err := cmd.Execute(); !errors.Is(err, ErrDisallowedKey) {
		t.Fatalf("expected disallowed error, got %v", err)
	}

	out.Reset()
	cmd = NewCommand(&out)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs([]string{"set", "virustotal_api_key", "shh"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("set secret: %v", err)
	}
	if strings.Contains(out.String(), "shh") {
		t.Errorf("set echoed secret: %s", out.String())
	}
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Errorf("%s mode = %o, want %o", path, got, want)
	}
}
