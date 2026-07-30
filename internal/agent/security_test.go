package agent

import (
	"bytes"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"llm-guard-agent/internal/config"
	"llm-guard-agent/internal/rules"
)

func TestExtractStructuredFileURLsIgnoresOrdinaryTextURLs(t *testing.T) {
	input := map[string]interface{}{
		"messages": []interface{}{
			map[string]interface{}{"content": "https://ordinary.example.invalid/page"},
			map[string]interface{}{
				"type":     "file_url",
				"file_url": map[string]interface{}{"url": "https://files.example.invalid/document.txt"},
			},
		},
	}
	got := extractStructuredFileURLs(input)
	if len(got) != 1 || got[0] != "https://files.example.invalid/document.txt" {
		t.Fatalf("extractStructuredFileURLs() = %#v", got)
	}
}

func TestFetchAndDetectDoesNotContactUnallowedHost(t *testing.T) {
	var calls atomic.Int32
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte("benign"))
	}))
	defer remote.Close()

	config.Cfg = config.AppConfig{}
	ok, _, description := fetchAndDetect(remote.URL + "/document.txt")
	if ok {
		t.Fatal("unallowed remote file was accepted")
	}
	if description != "remote_file_not_allowed" {
		t.Fatalf("description = %q", description)
	}
	if calls.Load() != 0 {
		t.Fatalf("unallowed host received %d request(s)", calls.Load())
	}
}

func TestFetchAndDetectAllowsConfiguredTextHost(t *testing.T) {
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ordinary documentation"))
	}))
	defer remote.Close()
	parsed, err := url.Parse(remote.URL)
	if err != nil {
		t.Fatal(err)
	}
	config.Cfg = config.AppConfig{AllowedFetchHosts: parsed.Host}
	if err := rules.LoadFromYAML("../../config/rules.yaml"); err != nil {
		t.Fatalf("load rules: %v", err)
	}

	ok, _, description := fetchAndDetect(remote.URL + "/document.txt")
	if !ok {
		t.Fatalf("configured remote file was rejected: %s", description)
	}
}

func TestFetchAndDetectRejectsRedirectToUnallowedHost(t *testing.T) {
	var destinationCalls atomic.Int32
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		destinationCalls.Add(1)
		_, _ = w.Write([]byte("should not be fetched"))
	}))
	defer destination.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL+"/document.txt", http.StatusFound)
	}))
	defer redirector.Close()
	parsed, err := url.Parse(redirector.URL)
	if err != nil {
		t.Fatal(err)
	}
	config.Cfg = config.AppConfig{AllowedFetchHosts: parsed.Host}

	ok, _, description := fetchAndDetect(redirector.URL + "/document.txt")
	if ok || description != "remote_file_fetch_failed" {
		t.Fatalf("redirect result = %v, %q", ok, description)
	}
	if destinationCalls.Load() != 0 {
		t.Fatalf("unallowed redirect target received %d request(s)", destinationCalls.Load())
	}
}

func TestTemporaryFileHandlerOnlyServesRegisteredFiles(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "document-*.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString("temporary content"); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	key, err := registerTemporaryFile(file.Name())
	if err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodGet, "/tmp/"+key, nil)
	recorder := httptest.NewRecorder()
	TemporaryFileHandler(recorder, request)
	if recorder.Code != http.StatusOK || recorder.Body.String() != "temporary content" {
		t.Fatalf("registered file response = %d %q", recorder.Code, recorder.Body.String())
	}
	if recorder.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("temporary file response is cacheable")
	}

	unregisterTemporaryFile(key)
	missing := httptest.NewRecorder()
	TemporaryFileHandler(missing, request)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("unregistered file status = %d", missing.Code)
	}

	listing := httptest.NewRecorder()
	TemporaryFileHandler(listing, httptest.NewRequest(http.MethodGet, "/tmp/", nil))
	if listing.Code != http.StatusNotFound {
		t.Fatalf("temporary directory listing status = %d", listing.Code)
	}
}

func TestRiskLogValueIsBoundedAndUTF8(t *testing.T) {
	value := strings.Repeat("界", maxLogContentBytes)
	got := truncateLogValue(value, maxLogContentBytes)
	if len(got) > maxLogContentBytes+len("...[truncated]") {
		t.Fatalf("truncated value length = %d", len(got))
	}
	if !utf8.ValidString(got) {
		t.Fatal("truncated value is not valid UTF-8")
	}
	if !strings.HasSuffix(got, "...[truncated]") {
		t.Fatal("truncated value does not include marker")
	}
}

func TestTransparentProxyDerivesTargetAndStripsSensitiveHeaders(t *testing.T) {
	var gotPath, gotAuthorization, gotForwarded string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RequestURI()
		gotAuthorization = r.Header.Get("Authorization")
		gotForwarded = r.Header.Get("X-Forwarded-For")
		w.Header().Set("Server", "private-upstream")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	config.Cfg = config.AppConfig{ApiKey: "configured-upstream-key", UpstreamTimeout: "5s"}
	handler := TransparentProxyHandler(upstream.URL + "/prefix/v1/chat/completions")
	request := httptest.NewRequest(http.MethodGet, "/v1/models?limit=1", nil)
	request.Header.Set("Authorization", "Bearer inbound-client-key")
	request.Header.Set("X-Forwarded-For", "192.0.2.10")
	recorder := httptest.NewRecorder()
	handler(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %q", recorder.Code, recorder.Body.String())
	}
	if gotPath != "/prefix/v1/models?limit=1" {
		t.Fatalf("upstream path = %q", gotPath)
	}
	if gotAuthorization != "Bearer configured-upstream-key" {
		t.Fatalf("upstream authorization = %q", gotAuthorization)
	}
	if gotForwarded != "" {
		t.Fatalf("forwarded client address = %q", gotForwarded)
	}
	if recorder.Header().Get("Server") != "" {
		t.Fatalf("response leaked upstream Server header: %q", recorder.Header().Get("Server"))
	}
}

func TestTransparentProxyRejectsUnsupportedMethod(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	config.Cfg = config.AppConfig{UpstreamTimeout: "5s"}

	request := httptest.NewRequest(http.MethodPut, "/v1/models", strings.NewReader("{}"))
	recorder := httptest.NewRecorder()
	TransparentProxyHandler(upstream.URL+"/v1/chat/completions")(recorder, request)

	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusMethodNotAllowed)
	}
	if calls.Load() != 0 {
		t.Fatalf("upstream received %d request(s)", calls.Load())
	}
}

func TestUpstreamRedirectDoesNotReceiveAuthorization(t *testing.T) {
	var redirectedCalls atomic.Int32
	redirected := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirectedCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer redirected.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirected.URL, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	config.Cfg = config.AppConfig{
		ApiKey:          "redirect-sensitive-api-key",
		UpstreamTimeout: "5s",
	}
	request := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	recorder := httptest.NewRecorder()
	TransparentProxyHandler(redirector.URL+"/v1/chat/completions")(recorder, request)

	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusBadGateway)
	}
	if redirectedCalls.Load() != 0 {
		t.Fatalf("redirect destination received %d request(s)", redirectedCalls.Load())
	}
}

func TestProxyFailureLogDoesNotExposeRequestOrConfiguration(t *testing.T) {
	var output bytes.Buffer
	previousWriter := log.Writer()
	previousFlags := log.Flags()
	log.SetOutput(&output)
	log.SetFlags(0)
	defer func() {
		log.SetOutput(previousWriter)
		log.SetFlags(previousFlags)
	}()

	const (
		modelURL = "http://127.0.0.1:1/v1/chat/completions"
		apiKey   = "test-sensitive-upstream-key"
		userText = "test-sensitive-user-input"
	)
	config.Cfg = config.AppConfig{
		ModelURL:        modelURL,
		ApiKey:          apiKey,
		UpstreamTimeout: "100ms",
	}
	body := `{"messages":[],"metadata":"` + userText + `"}`
	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	ProxyHandler(modelURL)(recorder, request)

	logged := output.String()
	for _, sensitive := range []string{modelURL, apiKey, userText, "127.0.0.1:1"} {
		if strings.Contains(logged, sensitive) {
			t.Fatalf("log leaked %q: %q", sensitive, logged)
		}
	}
	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusBadGateway)
	}
}

func TestProxyHandlerRejectsOversizedBody(t *testing.T) {
	request := httptest.NewRequest(
		http.MethodPost,
		"/v1/chat/completions",
		io.LimitReader(strings.NewReader(strings.Repeat("x", chatRequestLimit+1)), chatRequestLimit+1),
	)
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	ProxyHandler("https://example.invalid/v1/chat/completions")(recorder, request)

	if recorder.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusRequestEntityTooLarge)
	}
}

func TestTransparentProxyHonorsUpstreamTimeout(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(100 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	config.Cfg = config.AppConfig{UpstreamTimeout: "10ms"}

	request := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	recorder := httptest.NewRecorder()
	TransparentProxyHandler(upstream.URL+"/v1/chat/completions")(recorder, request)

	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusBadGateway)
	}
}

func TestUploadRejectsUnsupportedFileType(t *testing.T) {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("file", "image.png")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(part, "not an image")
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodPost, "/v1/upload", &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	recorder := httptest.NewRecorder()
	UploadHandler(recorder, request)
	if recorder.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("status = %d, body = %q", recorder.Code, recorder.Body.String())
	}
}

func TestUploadRejectsMismatchedPDFContent(t *testing.T) {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("file", "document.pdf")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(part, "plain text disguised as a PDF")
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodPost, "/v1/upload", &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	recorder := httptest.NewRecorder()
	UploadHandler(recorder, request)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body = %q", recorder.Code, recorder.Body.String())
	}
}
