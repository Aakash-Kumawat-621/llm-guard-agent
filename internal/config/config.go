package config

import (
	"errors"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type AppConfig struct {
	Listen            string `yaml:"Listen"`
	WebListen         string `yaml:"WebListen"`
	ModelURL          string `yaml:"model_url"`
	ModelName         string `yaml:"model_name"`
	ApiKey            string `yaml:"api_key"`
	RulesFile         string `yaml:"rules_file"`
	Platform          string `yaml:"platform"`
	OnnxURL           string `yaml:"onnx_url"`
	OnnxHealthURL     string `yaml:"onnx_health_url"`
	PublicFileBaseURL string `yaml:"public_file_base_url"`
	DashboardToken    string `yaml:"dashboard_token"`
	AllowedFetchHosts string `yaml:"allowed_fetch_hosts"`
	UpstreamTimeout   string `yaml:"upstream_timeout"`
}

var Cfg AppConfig

const defaultUpstreamTimeout = 120 * time.Second

func LoadConfig(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return errors.New("configuration file could not be read")
	}

	var cfg AppConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return errors.New("configuration file is invalid")
	}

	overrides := map[string]*string{
		"LLM_GUARD_LISTEN":               &cfg.Listen,
		"LLM_GUARD_WEB_LISTEN":           &cfg.WebListen,
		"LLM_GUARD_MODEL_URL":            &cfg.ModelURL,
		"LLM_GUARD_MODEL_NAME":           &cfg.ModelName,
		"LLM_GUARD_API_KEY":              &cfg.ApiKey,
		"LLM_GUARD_RULES_FILE":           &cfg.RulesFile,
		"LLM_GUARD_PLATFORM":             &cfg.Platform,
		"LLM_GUARD_ONNX_URL":             &cfg.OnnxURL,
		"LLM_GUARD_ONNX_HEALTH_URL":      &cfg.OnnxHealthURL,
		"LLM_GUARD_PUBLIC_FILE_BASE_URL": &cfg.PublicFileBaseURL,
		"LLM_GUARD_DASHBOARD_TOKEN":      &cfg.DashboardToken,
		"LLM_GUARD_ALLOWED_FETCH_HOSTS":  &cfg.AllowedFetchHosts,
		"LLM_GUARD_UPSTREAM_TIMEOUT":     &cfg.UpstreamTimeout,
	}
	for name, target := range overrides {
		if value, ok := os.LookupEnv(name); ok {
			*target = value
		}
	}
	if cfg.ModelURL == "" {
		return errors.New("upstream model URL is required; set LLM_GUARD_MODEL_URL or model_url")
	}
	if err := validateHTTPURL(cfg.ModelURL, true); err != nil {
		return errors.New("upstream model URL must be an HTTP(S) /v1/chat/completions endpoint")
	}
	if cfg.DashboardToken == "" {
		return errors.New("dashboard token is required; set LLM_GUARD_DASHBOARD_TOKEN or dashboard_token")
	}
	if len(cfg.DashboardToken) < 16 || len(cfg.DashboardToken) > 4096 {
		return errors.New("dashboard token must contain between 16 and 4096 bytes")
	}
	if cfg.PublicFileBaseURL != "" {
		if err := validateHTTPURL(cfg.PublicFileBaseURL, false); err != nil {
			return errors.New("public file base URL must be an HTTP(S) URL without credentials")
		}
	}
	if cfg.UpstreamTimeout == "" {
		cfg.UpstreamTimeout = defaultUpstreamTimeout.String()
	}
	timeout, err := time.ParseDuration(cfg.UpstreamTimeout)
	if err != nil || timeout <= 0 || timeout > 30*time.Minute {
		return errors.New("upstream timeout must be between 1ns and 30m")
	}
	for _, host := range cfg.AllowedFetchHostList() {
		parsed, err := url.Parse("http://" + host)
		if err != nil || parsed.Host != host || parsed.User != nil ||
			parsed.Hostname() == "" || strings.Contains(host, "*") ||
			parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return errors.New("allowed fetch hosts must be exact host or host:port values")
		}
	}

	Cfg = cfg
	return nil
}

func (c AppConfig) UpstreamTimeoutDuration() time.Duration {
	timeout, err := time.ParseDuration(c.UpstreamTimeout)
	if err != nil || timeout <= 0 {
		return defaultUpstreamTimeout
	}
	return timeout
}

func (c AppConfig) AllowedFetchHostList() []string {
	var hosts []string
	for _, raw := range strings.Split(c.AllowedFetchHosts, ",") {
		if host := strings.ToLower(strings.TrimSpace(raw)); host != "" {
			hosts = append(hosts, host)
		}
	}
	return hosts
}

func validateHTTPURL(raw string, requireChatEndpoint bool) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || parsed.User != nil {
		return errors.New("invalid URL")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return errors.New("invalid URL scheme")
	}
	if requireChatEndpoint && !strings.HasSuffix(strings.TrimRight(parsed.Path, "/"), "/v1/chat/completions") {
		return errors.New("invalid upstream path")
	}
	return nil
}
