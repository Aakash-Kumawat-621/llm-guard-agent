package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"llm-guard-agent/internal/agent"
	"llm-guard-agent/internal/config"
	"llm-guard-agent/internal/health"
)

const dashboardUsername = "llm-guard"

func NewGatewayHandler(cfg config.AppConfig) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/chat/completions", agent.ProxyHandler(cfg.ModelURL))
	mux.HandleFunc("/v1/upload", agent.UploadHandler)
	mux.HandleFunc("/v1/", agent.TransparentProxyHandler(cfg.ModelURL))
	mux.HandleFunc("/healthz", health.Handler(cfg.OnnxHealthURL))
	mux.HandleFunc("/tmp/", agent.TemporaryFileHandler)
	return mux
}

func NewDashboardHandler(cfg config.AppConfig) http.Handler {
	mux := http.NewServeMux()
	webRoot := findWebRoot()
	mux.HandleFunc("/api/delete_logs", agent.DeleteLogsAPIHandler)
	mux.HandleFunc("/api/logs", agent.LogsAPIHandler)
	mux.HandleFunc("/demo/chat/completions", agent.ProxyHandler(cfg.ModelURL))
	staticFiles := http.StripPrefix("/static/", http.FileServer(http.Dir(filepath.Join(webRoot, "static"))))
	mux.Handle("/static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path == "/static/" || strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r)
			return
		}
		staticFiles.ServeHTTP(w, r)
	}))
	mux.HandleFunc("/chat.html", dashboardPage(filepath.Join(webRoot, "templates", "chat.html")))
	indexPage := dashboardPage(filepath.Join(webRoot, "templates", "index.html"))
	mux.HandleFunc("/index.html", indexPage)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		indexPage(w, r)
	})
	return securityHeaders(basicAuth(cfg.DashboardToken, mux))
}

func findWebRoot() string {
	for _, candidate := range []string{"internal/web", "../web"} {
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			return candidate
		}
	}
	return "internal/web"
}

func dashboardPage(path string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		file, err := os.Open(path)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		http.ServeContent(w, r, info.Name(), info.ModTime(), file)
	}
}

func NewHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       35 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
}

func basicAuth(token string, next http.Handler) http.Handler {
	expectedUser := sha256.Sum256([]byte(dashboardUsername))
	expectedToken := sha256.Sum256([]byte(token))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		username, password, ok := r.BasicAuth()
		providedUser := sha256.Sum256([]byte(username))
		providedToken := sha256.Sum256([]byte(password))
		userMatch := subtle.ConstantTimeCompare(providedUser[:], expectedUser[:]) == 1
		tokenMatch := subtle.ConstantTimeCompare(providedToken[:], expectedToken[:]) == 1
		if !ok || !userMatch || !tokenMatch {
			w.Header().Set("WWW-Authenticate", `Basic realm="LLM Guard Dashboard", charset="UTF-8"`)
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Add("Vary", "Authorization")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}
