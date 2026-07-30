package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func writeTestConfig(t *testing.T) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "config.yaml")
	content := []byte(`Listen: ":1079"
WebListen: ":8888"
onnx_url: "http://localhost:8081/predict"
onnx_health_url: "http://localhost:8081/health"
model_url: "http://localhost:11434/v1/chat/completions"
model_name: "local-model"
api_key: "yaml-key"
rules_file: "config/rules.yaml"
platform: "openwebui"
public_file_base_url: ""
dashboard_token: "yaml-dashboard-token"
allowed_fetch_hosts: ""
upstream_timeout: "120s"
`)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("write test config: %v", err)
	}
	return path
}

func TestLoadConfigFromYAML(t *testing.T) {
	path := writeTestConfig(t)

	if err := LoadConfig(path); err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}

	if Cfg.Listen != ":1079" {
		t.Fatalf("Listen = %q, want %q", Cfg.Listen, ":1079")
	}
	if Cfg.ModelURL != "http://localhost:11434/v1/chat/completions" {
		t.Fatalf("ModelURL = %q", Cfg.ModelURL)
	}
	if Cfg.RulesFile != "config/rules.yaml" {
		t.Fatalf("RulesFile = %q", Cfg.RulesFile)
	}
}

func TestLoadConfigEnvironmentOverrides(t *testing.T) {
	path := writeTestConfig(t)
	overrides := map[string]string{
		"LLM_GUARD_LISTEN":               ":2079",
		"LLM_GUARD_WEB_LISTEN":           ":9888",
		"LLM_GUARD_ONNX_URL":             "http://localhost:9081/predict",
		"LLM_GUARD_ONNX_HEALTH_URL":      "http://localhost:9081/health",
		"LLM_GUARD_MODEL_URL":            "https://example.invalid/v1/chat/completions",
		"LLM_GUARD_MODEL_NAME":           "environment-model",
		"LLM_GUARD_API_KEY":              "environment-key",
		"LLM_GUARD_RULES_FILE":           "config/custom-rules.yaml",
		"LLM_GUARD_PLATFORM":             "dify",
		"LLM_GUARD_PUBLIC_FILE_BASE_URL": "https://files.example.invalid",
		"LLM_GUARD_DASHBOARD_TOKEN":      "environment-dashboard-token",
		"LLM_GUARD_ALLOWED_FETCH_HOSTS":  "files.example.invalid,cdn.example.invalid:8443",
		"LLM_GUARD_UPSTREAM_TIMEOUT":     "90s",
	}
	for name, value := range overrides {
		t.Setenv(name, value)
	}

	if err := LoadConfig(path); err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}

	got := map[string]string{
		"LLM_GUARD_LISTEN":               Cfg.Listen,
		"LLM_GUARD_WEB_LISTEN":           Cfg.WebListen,
		"LLM_GUARD_ONNX_URL":             Cfg.OnnxURL,
		"LLM_GUARD_ONNX_HEALTH_URL":      Cfg.OnnxHealthURL,
		"LLM_GUARD_MODEL_URL":            Cfg.ModelURL,
		"LLM_GUARD_MODEL_NAME":           Cfg.ModelName,
		"LLM_GUARD_API_KEY":              Cfg.ApiKey,
		"LLM_GUARD_RULES_FILE":           Cfg.RulesFile,
		"LLM_GUARD_PLATFORM":             Cfg.Platform,
		"LLM_GUARD_PUBLIC_FILE_BASE_URL": Cfg.PublicFileBaseURL,
		"LLM_GUARD_DASHBOARD_TOKEN":      Cfg.DashboardToken,
		"LLM_GUARD_ALLOWED_FETCH_HOSTS":  Cfg.AllowedFetchHosts,
		"LLM_GUARD_UPSTREAM_TIMEOUT":     Cfg.UpstreamTimeout,
	}
	for name, want := range overrides {
		if got[name] != want {
			t.Errorf("%s = %q, want %q", name, got[name], want)
		}
	}
}

func TestLoadConfigRequiresModelURLWithoutLeakingSecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	content := []byte(`Listen: ":1079"
WebListen: ":8888"
onnx_url: "http://localhost:8081/predict"
onnx_health_url: "http://localhost:8081/health"
api_key: "do-not-leak-this-value"
rules_file: "config/rules.yaml"
dashboard_token: "do-not-leak-this-dashboard-value"
`)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("write test config: %v", err)
	}
	t.Setenv("LLM_GUARD_MODEL_URL", "")

	err := LoadConfig(path)
	if err == nil {
		t.Fatal("LoadConfig() error = nil, want missing model URL error")
	}
	if got := err.Error(); got != "upstream model URL is required; set LLM_GUARD_MODEL_URL or model_url" {
		t.Fatalf("LoadConfig() error = %q", got)
	}
	if strings.Contains(err.Error(), "do-not-leak") {
		t.Fatalf("LoadConfig() leaked a secret: %q", err)
	}
}

func TestLoadConfigRequiresDashboardTokenWithoutLeakingValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	content := []byte(`Listen: ":1079"
WebListen: ":8888"
onnx_url: "http://localhost:8081/predict"
onnx_health_url: "http://localhost:8081/health"
model_url: "https://example.invalid/v1/chat/completions"
api_key: "do-not-leak-api-key"
rules_file: "config/rules.yaml"
`)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("write test config: %v", err)
	}

	err := LoadConfig(path)
	if err == nil {
		t.Fatal("LoadConfig() error = nil, want missing dashboard token error")
	}
	if got := err.Error(); got != "dashboard token is required; set LLM_GUARD_DASHBOARD_TOKEN or dashboard_token" {
		t.Fatalf("LoadConfig() error = %q", got)
	}
	if strings.Contains(err.Error(), "do-not-leak") {
		t.Fatalf("LoadConfig() leaked a secret: %q", err)
	}
}

func TestLoadConfigRejectsCredentialedOrNonChatModelURL(t *testing.T) {
	path := writeTestConfig(t)
	for _, value := range []string{
		"https://user:secret@example.invalid/v1/chat/completions",
		"https://example.invalid/v1/models",
		"file:///tmp/model",
	} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("LLM_GUARD_MODEL_URL", value)
			err := LoadConfig(path)
			if err == nil {
				t.Fatal("LoadConfig() error = nil, want invalid model URL error")
			}
			if strings.Contains(err.Error(), value) || strings.Contains(err.Error(), "secret") {
				t.Fatalf("LoadConfig() leaked model URL: %q", err)
			}
		})
	}
}

func TestAllowedFetchHostList(t *testing.T) {
	cfg := AppConfig{AllowedFetchHosts: " Files.Example.Invalid, localhost:8080, "}
	got := cfg.AllowedFetchHostList()
	want := []string{"files.example.invalid", "localhost:8080"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("AllowedFetchHostList() = %#v, want %#v", got, want)
	}
}

func TestEnvironmentCanClearOptionalAPIKey(t *testing.T) {
	path := writeTestConfig(t)
	t.Setenv("LLM_GUARD_API_KEY", "")

	if err := LoadConfig(path); err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}
	if Cfg.ApiKey != "" {
		t.Fatalf("ApiKey = %q, want empty environment override", Cfg.ApiKey)
	}
}

func TestLoadConfigRejectsWeakDashboardToken(t *testing.T) {
	path := writeTestConfig(t)
	t.Setenv("LLM_GUARD_DASHBOARD_TOKEN", "short")

	err := LoadConfig(path)
	if err == nil {
		t.Fatal("LoadConfig() error = nil, want weak token error")
	}
	if strings.Contains(err.Error(), "short") {
		t.Fatalf("LoadConfig() leaked dashboard token: %q", err)
	}
}

func TestLoadConfigRejectsInvalidAllowedFetchHost(t *testing.T) {
	for _, value := range []string{"files.example.invalid/path", "*.example.invalid"} {
		t.Run(value, func(t *testing.T) {
			path := writeTestConfig(t)
			t.Setenv("LLM_GUARD_ALLOWED_FETCH_HOSTS", value)

			err := LoadConfig(path)
			if err == nil {
				t.Fatal("LoadConfig() error = nil, want invalid host error")
			}
			if strings.Contains(err.Error(), "example.invalid") {
				t.Fatalf("LoadConfig() leaked configured host: %q", err)
			}
		})
	}
}
