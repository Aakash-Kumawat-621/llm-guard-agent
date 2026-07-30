package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"llm-guard-agent/internal/config"
	"llm-guard-agent/internal/multimodal"
	"llm-guard-agent/internal/rules"
)

const (
	chatRequestLimit    = 2 << 20
	proxyRequestLimit   = 32 << 20
	uploadRequestLimit  = 32 << 20
	upstreamReplyLimit  = 32 << 20
	remoteFileLimit     = 10 << 20
	remoteFetchTimeout  = 10 * time.Second
	maxRemoteRedirects  = 3
	temporaryTokenBytes = 32
	maxLogContentBytes  = 64 << 10
	maxLogFieldBytes    = 4 << 10
	maxLogEntries       = 10_000
)

var (
	errBodyTooLarge      = errors.New("request body too large")
	errReplyTooLarge     = errors.New("upstream response too large")
	errRemoteNotAllowed  = errors.New("remote file host is not allowed")
	errUnsupportedFile   = errors.New("unsupported file type")
	errInvalidFile       = errors.New("invalid file content")
	temporaryFilesMu     sync.RWMutex
	activeTemporaryFiles = map[string]string{}
)

func readRequestBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxBytesError *http.MaxBytesError
		if errors.As(err, &maxBytesError) {
			return nil, errBodyTooLarge
		}
		return nil, errors.New("request body could not be read")
	}
	return body, nil
}

func readResponseBody(resp *http.Response, limit int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, errors.New("upstream response could not be read")
	}
	if int64(len(body)) > limit {
		return nil, errReplyTooLarge
	}
	return body, nil
}

func upstreamClient() *http.Client {
	return &http.Client{
		Timeout: config.Cfg.UpstreamTimeoutDuration(),
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("upstream redirects are disabled")
		},
	}
}

func transparentTarget(modelURL, requestPath, rawQuery string) (string, error) {
	upstream, err := url.Parse(modelURL)
	if err != nil {
		return "", errors.New("invalid upstream endpoint")
	}
	chatSuffix := "/v1/chat/completions"
	path := strings.TrimRight(upstream.Path, "/")
	if !strings.HasSuffix(path, chatSuffix) {
		return "", errors.New("invalid upstream endpoint")
	}
	prefix := strings.TrimSuffix(path, chatSuffix)
	upstream.Path = strings.TrimRight(prefix, "/") + requestPath
	upstream.RawPath = ""
	upstream.RawQuery = rawQuery
	upstream.Fragment = ""
	return upstream.String(), nil
}

func copyUpstreamRequestHeaders(dst, src http.Header) {
	for name, values := range src {
		if shouldStripRequestHeader(name) {
			continue
		}
		for _, value := range values {
			dst.Add(name, value)
		}
	}
	dst.Del("Authorization")
	if config.Cfg.ApiKey != "" {
		dst.Set("Authorization", "Bearer "+config.Cfg.ApiKey)
	}
}

func copyUpstreamResponseHeaders(dst, src http.Header) {
	for name, values := range src {
		if shouldStripResponseHeader(name) {
			continue
		}
		for _, value := range values {
			dst.Add(name, value)
		}
	}
}

func shouldStripRequestHeader(name string) bool {
	switch strings.ToLower(name) {
	case "authorization", "connection", "keep-alive", "proxy-authenticate",
		"proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade",
		"forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-port",
		"x-forwarded-proto", "x-real-ip", "cf-connecting-ip", "true-client-ip",
		"cookie", "user-agent", "x-amzn-trace-id":
		return true
	default:
		return false
	}
}

func shouldStripResponseHeader(name string) bool {
	switch strings.ToLower(name) {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
		"te", "trailer", "transfer-encoding", "upgrade", "server", "via",
		"x-powered-by", "set-cookie", "alt-svc", "server-timing":
		return true
	default:
		return false
	}
}

func extractStructuredFileURLs(data interface{}) []string {
	var found []string
	var visit func(interface{})
	visit = func(value interface{}) {
		switch typed := value.(type) {
		case map[string]interface{}:
			contentType, _ := typed["type"].(string)
			for key, child := range typed {
				lowerKey := strings.ToLower(key)
				if lowerKey == "file_url" || lowerKey == "image_url" ||
					(lowerKey == "url" && (contentType == "file_url" || contentType == "image_url" || contentType == "input_file")) {
					found = append(found, urlsFromValue(child)...)
				}
				visit(child)
			}
		case []interface{}:
			for _, child := range typed {
				visit(child)
			}
		}
	}
	visit(data)
	return uniqueStrings(found)
}

func urlsFromValue(value interface{}) []string {
	switch typed := value.(type) {
	case string:
		if strings.HasPrefix(typed, "http://") || strings.HasPrefix(typed, "https://") {
			return []string{typed}
		}
	case map[string]interface{}:
		if raw, ok := typed["url"].(string); ok &&
			(strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://")) {
			return []string{raw}
		}
	}
	return nil
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}

func fetchAndDetect(rawURL string) (bool, string, string) {
	allowed := make(map[string]struct{})
	allowedHostnames := make(map[string]struct{})
	explicitPrivateHostnames := make(map[string]struct{})
	for _, host := range config.Cfg.AllowedFetchHostList() {
		allowed[host] = struct{}{}
		parsed, err := url.Parse("http://" + host)
		if err != nil {
			continue
		}
		hostname := strings.ToLower(parsed.Hostname())
		allowedHostnames[hostname] = struct{}{}
		if net.ParseIP(hostname) != nil || hostname == "localhost" {
			explicitPrivateHostnames[hostname] = struct{}{}
		}
	}
	validate := func(candidate *url.URL) error {
		if candidate == nil || candidate.User != nil || candidate.Host == "" {
			return errRemoteNotAllowed
		}
		if candidate.Scheme != "http" && candidate.Scheme != "https" {
			return errRemoteNotAllowed
		}
		if _, ok := allowed[strings.ToLower(candidate.Host)]; !ok {
			return errRemoteNotAllowed
		}
		return nil
	}

	parsed, err := url.Parse(rawURL)
	if err != nil || validate(parsed) != nil {
		return false, "", "remote_file_not_allowed"
	}

	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			hostname, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, errRemoteNotAllowed
			}
			hostname = strings.ToLower(strings.Trim(hostname, "[]"))
			if _, ok := allowedHostnames[hostname]; !ok {
				return nil, errRemoteNotAllowed
			}
			_, allowPrivate := explicitPrivateHostnames[hostname]
			addresses, err := net.DefaultResolver.LookupIPAddr(ctx, hostname)
			if err != nil {
				return nil, errRemoteNotAllowed
			}
			for _, resolved := range addresses {
				if !allowPrivate && isPrivateOrSpecialIP(resolved.IP) {
					continue
				}
				connection, dialErr := dialer.DialContext(
					ctx,
					network,
					net.JoinHostPort(resolved.IP.String(), port),
				)
				if dialErr == nil {
					return connection, nil
				}
			}
			return nil, errRemoteNotAllowed
		},
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 8 * time.Second,
	}
	client := &http.Client{
		Timeout:   remoteFetchTimeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRemoteRedirects {
				return errors.New("too many redirects")
			}
			return validate(req.URL)
		},
	}
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, parsed.String(), nil)
	if err != nil {
		return false, "", "remote_file_invalid"
	}
	request.Header.Set("Accept", "application/pdf,text/plain,text/markdown")
	resp, err := client.Do(request)
	if err != nil {
		return false, "", "remote_file_fetch_failed"
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return false, "", "remote_file_fetch_failed"
	}
	content, err := readResponseBody(resp, remoteFileLimit)
	if err != nil {
		return false, "", "remote_file_too_large"
	}

	extension := strings.ToLower(filepath.Ext(parsed.Path))
	if extension == "" {
		extension = extensionForContentType(resp.Header.Get("Content-Type"))
	}
	temp, err := os.CreateTemp("", "llm-guard-remote-*"+extension)
	if err != nil {
		return false, "", "remote_file_processing_failed"
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return false, "", "remote_file_processing_failed"
	}
	if _, err := temp.Write(content); err != nil {
		_ = temp.Close()
		return false, "", "remote_file_processing_failed"
	}
	if err := temp.Close(); err != nil {
		return false, "", "remote_file_processing_failed"
	}

	if err := validateInspectableFile(tempPath, "remote"+extension, resp.Header.Get("Content-Type")); err != nil {
		return false, "", "remote_file_invalid"
	}
	text, err := multimodal.ParseFile(tempPath)
	if err != nil {
		return false, "", "remote_file_processing_failed"
	}
	keywords, descriptions := rules.MatchAllSlidingWindow(text, "input", 5, 1)
	if len(keywords) > 0 {
		return false, strings.Join(keywords, ", "), strings.Join(descriptions, ", ")
	}
	return true, "", ""
}

func extensionForContentType(contentType string) string {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return ""
	}
	switch mediaType {
	case "application/pdf":
		return ".pdf"
	case "text/plain":
		return ".txt"
	case "text/markdown":
		return ".md"
	default:
		return ""
	}
}

func isPrivateOrSpecialIP(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ipv4 := ip.To4(); ipv4 != nil {
		return ipv4[0] == 0 || (ipv4[0] == 100 && ipv4[1]&0xc0 == 0x40)
	}
	return false
}

func validateInspectableFile(path, originalName, declaredContentType string) error {
	extension := strings.ToLower(filepath.Ext(originalName))
	if extension != ".pdf" && extension != ".txt" && extension != ".md" {
		return errUnsupportedFile
	}
	file, err := os.Open(path)
	if err != nil {
		return errInvalidFile
	}
	defer file.Close()
	content, err := io.ReadAll(file)
	if err != nil {
		return errInvalidFile
	}
	head := content
	if len(head) > 512 {
		head = head[:512]
	}
	detectedContentType, _, err := mime.ParseMediaType(http.DetectContentType(head))
	if err != nil {
		return errInvalidFile
	}
	declaredContentType, _, err = mime.ParseMediaType(declaredContentType)
	if err != nil {
		return errInvalidFile
	}
	if extension == ".pdf" {
		if detectedContentType != "application/pdf" ||
			(declaredContentType != "application/pdf" && declaredContentType != "application/octet-stream") ||
			!strings.HasPrefix(string(head), "%PDF-") {
			return errInvalidFile
		}
		return nil
	}
	if detectedContentType != "text/plain" ||
		(declaredContentType != "text/plain" && declaredContentType != "text/markdown" &&
			declaredContentType != "application/octet-stream") ||
		!utf8.Valid(content) || containsNUL(content) {
		return errInvalidFile
	}
	return nil
}

func containsNUL(data []byte) bool {
	for _, value := range data {
		if value == 0 {
			return true
		}
	}
	return false
}

func truncateLogValue(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	value = value[:limit]
	for !utf8.ValidString(value) {
		value = value[:len(value)-1]
	}
	return value + "...[truncated]"
}

func registerTemporaryFile(path string) (string, error) {
	random := make([]byte, temporaryTokenBytes)
	if _, err := rand.Read(random); err != nil {
		return "", errors.New("temporary file token could not be generated")
	}
	key := hex.EncodeToString(random) + strings.ToLower(filepath.Ext(path))
	temporaryFilesMu.Lock()
	activeTemporaryFiles[key] = path
	temporaryFilesMu.Unlock()
	return key, nil
}

func unregisterTemporaryFile(key string) {
	temporaryFilesMu.Lock()
	delete(activeTemporaryFiles, key)
	temporaryFilesMu.Unlock()
}

func TemporaryFileHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	key := strings.TrimPrefix(r.URL.Path, "/tmp/")
	if key == "" || strings.Contains(key, "/") || filepath.Base(key) != key {
		http.NotFound(w, r)
		return
	}
	temporaryFilesMu.RLock()
	path, ok := activeTemporaryFiles[key]
	temporaryFilesMu.RUnlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", "attachment")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeFile(w, r, path)
}
