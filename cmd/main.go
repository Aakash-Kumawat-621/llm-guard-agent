package main

import (
	"log"
	"net/http"
	"os"

	"llm-guard-agent/internal/agent"
	"llm-guard-agent/internal/config"
	"llm-guard-agent/internal/health"
	"llm-guard-agent/internal/rules"
)

func main() {
	configPath := os.Getenv("LLM_GUARD_CONFIG")
	if configPath == "" {
		configPath = "config/config.yaml"
	}
	if err := config.LoadConfig(configPath); err != nil {
		log.Fatal("配置加载失败:", err)
	}

	if err := rules.LoadFromYAML(config.Cfg.RulesFile); err != nil {
		log.Fatal("加载规则文件失败:", err)
	}

	// 注册代理路由，兼容 OpenAI 接口标准
	http.HandleFunc("/v1/chat/completions", agent.ProxyHandler(config.Cfg.ModelURL))
	http.HandleFunc("/v1/upload", agent.UploadHandler)

	// 其它 /v1/* 路径全部透明转发
	http.HandleFunc("/v1/", agent.TransparentProxyHandler(config.Cfg.ModelURL))
	agent.LoadJsonLogs()
	http.HandleFunc("/api/delete_logs", agent.DeleteLogsAPIHandler)

	http.HandleFunc("/api/logs", agent.LogsAPIHandler)
	http.HandleFunc("/healthz", health.Handler(config.Cfg.OnnxHealthURL))
	http.Handle("/tmp/", http.StripPrefix("/tmp/", http.FileServer(http.Dir(agent.UploadDirectory()))))

	go func() {
		log.Printf("Web日志页面监听: http://0.0.0.0%s/index.html", config.Cfg.WebListen)
		http.Handle("/", http.FileServer(http.Dir("internal/web/templates")))
		if err := http.ListenAndServe(config.Cfg.WebListen, nil); err != nil {
			log.Fatal("Web服务启动失败:", err)
		}
	}()

	log.Printf("大模型越狱防护系统 Agent 运行中，监听地址 0.0.0.0%s，已加载规则数: %d", config.Cfg.Listen, len(rules.AllRules()))
	if err := http.ListenAndServe(config.Cfg.Listen, nil); err != nil {
		log.Fatal("服务启动失败:", err)
	}
}
