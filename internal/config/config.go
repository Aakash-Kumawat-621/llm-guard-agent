package config

import (
	"errors"
	"os"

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
}

var Cfg AppConfig

func LoadConfig(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}

	var cfg AppConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return err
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
	}
	for name, target := range overrides {
		if value, ok := os.LookupEnv(name); ok && value != "" {
			*target = value
		}
	}
	if cfg.ModelURL == "" {
		return errors.New("upstream model URL is required; set LLM_GUARD_MODEL_URL or model_url")
	}

	Cfg = cfg
	return nil
}
