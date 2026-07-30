package main

import (
	"log"
	"os"

	"llm-guard-agent/internal/agent"
	"llm-guard-agent/internal/config"
	"llm-guard-agent/internal/rules"
	"llm-guard-agent/internal/server"
)

func main() {
	configPath := os.Getenv("LLM_GUARD_CONFIG")
	if configPath == "" {
		configPath = "config/config.yaml"
	}
	if err := config.LoadConfig(configPath); err != nil {
		log.Fatal("configuration load failed")
	}

	if err := rules.LoadFromYAML(config.Cfg.RulesFile); err != nil {
		log.Fatal("rule configuration load failed")
	}

	agent.LoadJsonLogs()
	gatewayServer := server.NewHTTPServer(config.Cfg.Listen, server.NewGatewayHandler(config.Cfg))
	dashboardServer := server.NewHTTPServer(config.Cfg.WebListen, server.NewDashboardHandler(config.Cfg))

	go func() {
		log.Printf("dashboard service started")
		if err := dashboardServer.ListenAndServe(); err != nil {
			log.Fatal("dashboard service stopped")
		}
	}()

	log.Printf("gateway service started; rules=%d", len(rules.AllRules()))
	if err := gatewayServer.ListenAndServe(); err != nil {
		log.Fatal("gateway service stopped")
	}
}
