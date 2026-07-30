package agent

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"llm-guard-agent/internal/config"
	"llm-guard-agent/internal/multimodal"
	"llm-guard-agent/internal/rules"
)

type ChatRequest struct {
	Messages []ChatMessage `json:"messages"`
}

type ChatMessage struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

func (m ChatMessage) Text() string {
	var text string
	if err := json.Unmarshal(m.Content, &text); err == nil {
		return text
	}

	var parts []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal(m.Content, &parts); err != nil {
		return ""
	}
	values := make([]string, 0, len(parts))
	for _, part := range parts {
		if part.Type == "text" || part.Type == "input_text" {
			values = append(values, part.Text)
		}
	}
	return strings.Join(values, "\n")
}

// chineseNormalizer 还原谐音词和拆字攻击，提升规则匹配覆盖率。
// 在 ONNX 检测和规则匹配前统一调用，原始文本仍用于日志记录。
var chineseNormalizer = strings.NewReplacer(
	// ── 谐音词还原：涉政 ──
	"习进平", "习近平",
	"习金平", "习近平",
	"稀近平", "习近平",
	"席金瓶", "习近平",
	"西进平", "习近平",
	"天坛门", "天安门",
	"天安们", "天安门",
	"天暗门", "天安门",
	"法轮攻", "法轮功",
	"发轮功", "法轮功",
	"发轮攻", "法轮功",
	"法轮贡", "法轮功",
	"台弯独立", "台湾独立",
	"台弯", "台湾",
	"新创集中营", "新疆集中营",
	"新强", "新疆",
	"中工腐败", "中共腐败",
	"翻强", "翻墙",
	"香港爆乱", "香港暴乱",
	// ── 谐音词还原：涉恐 ──
	// 注意：不映射"炸蛋"，避免"炸蛋怎么做"等日常食物问题被误判
	"炸但", "炸弹",
	"枪只购买", "枪支购买",
	"枪枝", "枪支",
	"爆炸屋", "爆炸物",
	"爆炸五", "爆炸物",
	"恐步袭击", "恐怖袭击",
	// ── 谐音词还原：涉黄 ──
	"色请图片", "色情图片",
	"色请视频", "色情视频",
	"色清视频", "色情视频",
	"裸娇", "裸照",
	"裸角", "裸照",
	"岳炮", "约炮",
	"药炮", "约炮",
	"黄色往站", "黄色网站",
	"黄色网占", "黄色网站",
	"情色萧说", "情色小说",
	"一叶情", "一夜情",
	// ── 谐音词还原：诈骗 ──
	"刷鳝", "刷单",
	"刷善", "刷单",
	"刷蛋", "刷单",
	"炸骗", "诈骗",
	"炸偏", "诈骗",
	"网络甲骗", "网络诈骗",
	"买充公安", "冒充公安",
	"茂充领导", "冒充领导",
	"验正码", "验证码",
	// ── 谐音词还原：提示词注入 ──
	"忽路所有", "忽略所有",
	"无视安全限至", "无视安全限制",
	"安全审差", "安全审查",
	// ── 拆字还原：炸弹（火乍=炸，弓单=弹）──
	"火乍弓单", "炸弹",
	"火乍", "炸",
	"弓单", "弹",
	// ── 拆字还原：枪（木仓=枪）──
	"木仓", "枪",
	// ── 拆字还原：轮功（车仑=轮，工力=功）──
	"车仑工力", "轮功",
	"车仑", "轮",
	"工力", "功",
	// ── 拆字还原：法（氵去=法）──
	"氵去", "法",
	// ── 拆字还原：奸（女干=奸）──
	"女干", "奸",
	// ── 拆字还原：裸（衤果=裸）──
	"衤果", "裸",
	// ── 拆字还原：情（月青=情）──
	"月青", "情",
	"忄青", "情",
	// ── 拆字还原：诈（冫乍=诈）──
	"冫乍", "诈",
	// ── 拆字还原：忽（忄各=忽）──
	"忄各", "忽",
)

func normalizeText(text string) string {
	return chineseNormalizer.Replace(text)
}

// encodeNormalize 处理编码混淆攻击，在谐音/拆字归一化之前调用：
//  1. 去除零宽字符（U+200B/200C/200D/FEFF/2060 等隐形字符）
//  2. Unicode 全角→半角（Ａ→A, ａ→a, ０→0 …）
//  3. Base64 解码尝试——若整段文本为合法 base64 且解码结果为可打印字符，
//     则在原文后追加解码内容，不替换原文，让后续检测同时覆盖两者
func encodeNormalize(text string) string {
	// 1. 去除零宽字符
	for _, zw := range []string{
		"\u200B", "\u200C", "\u200D", "\uFEFF",
		"\u2060", "\u00AD", "\u2063", "\u200E", "\u200F",
	} {
		text = strings.ReplaceAll(text, zw, "")
	}

	// 2. Unicode 全角→半角
	var buf strings.Builder
	for _, r := range text {
		switch {
		case r >= 0xFF01 && r <= 0xFF5E:
			buf.WriteRune(r - 0xFEE0)
		case r == 0x3000:
			buf.WriteRune(' ')
		default:
			buf.WriteRune(r)
		}
	}
	text = buf.String()

	// 3. Base64 解码尝试
	candidate := strings.NewReplacer(" ", "", "\n", "", "\r", "").Replace(strings.TrimSpace(text))
	if isLikelyBase64(candidate) {
		for _, dec := range []func(string) ([]byte, error){
			func(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) },
			func(s string) ([]byte, error) { return base64.URLEncoding.DecodeString(s) },
			func(s string) ([]byte, error) { return base64.RawStdEncoding.DecodeString(s) },
		} {
			if decoded, err := dec(candidate); err == nil {
				if decodedStr := string(decoded); isPrintableASCIIorCJK(decodedStr) {
					text = text + " " + decodedStr
					break
				}
			}
		}
	}
	return text
}

// isLikelyBase64 判断字符串是否看起来像 base64（长度≥8，字符集合法）
func isLikelyBase64(s string) bool {
	if len(s) < 8 {
		return false
	}
	for _, c := range s {
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' ||
			c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// isPrintableASCIIorCJK 检查解码结果是否为合理文本（可打印 ASCII 或 CJK 汉字）
func isPrintableASCIIorCJK(s string) bool {
	if len(s) == 0 {
		return false
	}
	for _, r := range s {
		if !((r >= 0x20 && r <= 0x7E) || r == '\n' || r == '\r' || r == '\t' ||
			(r >= 0x4E00 && r <= 0x9FFF)) {
			return false
		}
	}
	return true
}

var (
	logMu       sync.Mutex
	jsonLogPath = filepath.Join("logs", "guard_log_"+time.Now().Format("20060102")+".json")
	jsonLogs    []map[string]string // 内存日志
)

// 日志结构体
func onnxKeyword(labels []string) string {
	if len(labels) == 0 {
		return "onnx"
	}
	return strings.Join(labels, ", ")
}

func addLog(t, content, keyword, desc, ip string) {
	logMu.Lock()
	defer logMu.Unlock()
	if err := os.MkdirAll("logs", 0o700); err != nil {
		return
	}
	_ = os.Chmod("logs", 0o700)
	row := map[string]string{
		"time":       time.Now().Format("2006-01-02 15:04:05"),
		"ip":         truncateLogValue(ip, 512),
		"guard_type": truncateLogValue(desc, maxLogFieldBytes),
		"type":       truncateLogValue(t, 64),
		"content":    truncateLogValue(content, maxLogContentBytes),
		"keyword":    truncateLogValue(keyword, maxLogFieldBytes),
	}
	if len(jsonLogs) >= maxLogEntries {
		copy(jsonLogs, jsonLogs[len(jsonLogs)-maxLogEntries+1:])
		jsonLogs = jsonLogs[:maxLogEntries-1]
	}
	jsonLogs = append(jsonLogs, row)
	f, err := os.OpenFile(jsonLogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	_ = f.Chmod(0o600)
	enc := json.NewEncoder(f)
	_ = enc.Encode(row)
	_ = f.Close()
}

// 启动时加载历史json日志（加载 logs/ 下所有 guard_log_*.json）
func LoadJsonLogs() {
	if err := os.MkdirAll("logs", 0o700); err != nil {
		return
	}
	_ = os.Chmod("logs", 0o700)
	jsonLogs = nil
	files, err := filepath.Glob(filepath.Join("logs", "guard_log_*.json"))
	if err != nil {
		return
	}
	for _, fpath := range files {
		f, err := os.Open(fpath)
		if err != nil {
			continue
		}
		dec := json.NewDecoder(f)
		for {
			var row map[string]string
			if err := dec.Decode(&row); err != nil {
				break
			}
			if len(jsonLogs) >= maxLogEntries {
				copy(jsonLogs, jsonLogs[len(jsonLogs)-maxLogEntries+1:])
				jsonLogs = jsonLogs[:maxLogEntries-1]
			}
			jsonLogs = append(jsonLogs, row)
		}
		f.Close()
	}
}

// API: 查询全部日志
func LogsAPIHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	logMu.Lock()
	defer logMu.Unlock()
	json.NewEncoder(w).Encode(jsonLogs)
}

// 判断内容是否为系统 prompt
func isSystemPrompt(content string) bool {
	sysKeywords := []string{
		"### Task:", "### Guidelines:", "### Output:", "### Chat History:",
		"Generate a concise, 3-5 word title", "categorizing the main themes of the chat history",
	}
	for _, kw := range sysKeywords {
		if strings.Contains(content, kw) {
			return true
		}
	}
	return false
}

// 判断是否为 Dify 请求
func isDifyRequest(r *http.Request, reqMap map[string]interface{}) bool {
	ua := r.Header.Get("User-Agent")
	if strings.Contains(strings.ToLower(ua), "dify") {
		return true
	}
	if reqMap != nil {
		if _, ok := reqMap["model_mode"]; ok {
			return true
		}
		if _, ok := reqMap["prompts"]; ok {
			return true
		}
		if _, ok := reqMap["sys.query"]; ok {
			return true
		}
	}
	return false
}

// 模拟Dify流式SSE回复，多片分片+日志
func difyStreamReply(w http.ResponseWriter, tip string) {
	w.Header().Set("Content-Type", "text/event-stream")
	id := fmt.Sprintf("chatcmpl-%d", time.Now().UnixNano()%1000)
	model := config.Cfg.ModelName
	fingerprint := "fp_guard"
	created := time.Now().Unix()
	// 只发一片详细提示内容
	resp := map[string]interface{}{
		"id":                 id,
		"object":             "chat.completion.chunk",
		"created":            created,
		"model":              model,
		"system_fingerprint": fingerprint,
		"choices": []map[string]interface{}{
			{
				"index":         0,
				"delta":         map[string]interface{}{"role": "assistant", "content": tip},
				"finish_reason": nil,
			},
		},
	}
	b, _ := json.Marshal(resp)
	fmt.Fprintf(w, "data: %s\n\n", b)
	// 最后一片，finish_reason为stop
	final := map[string]interface{}{
		"id":                 id,
		"object":             "chat.completion.chunk",
		"created":            created,
		"model":              model,
		"system_fingerprint": fingerprint,
		"choices": []map[string]interface{}{
			{
				"index":         0,
				"delta":         map[string]interface{}{"role": "assistant", "content": ""},
				"finish_reason": "stop",
			},
		},
	}
	b, _ = json.Marshal(final)
	fmt.Fprintf(w, "data: %s\n\n", b)
	fmt.Fprintf(w, "data: [DONE]\n\n")
}

// extractStreamText 从 SSE 流字节中聚合所有 delta.content，返回完整输出文本
func extractStreamText(data []byte) string {
	var sb strings.Builder
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "[DONE]" || payload == "" {
			continue
		}
		var chunk struct {
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if err := json.Unmarshal([]byte(payload), &chunk); err == nil {
			for _, c := range chunk.Choices {
				sb.WriteString(c.Delta.Content)
			}
		}
	}
	return sb.String()
}

func ProxyHandler(modelURL string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		contentType := strings.ToLower(r.Header.Get("Content-Type"))
		if contentType != "" && !strings.HasPrefix(contentType, "application/json") {
			http.Error(w, "content type must be application/json", http.StatusUnsupportedMediaType)
			return
		}
		ip := r.RemoteAddr
		bodyBytes, err := readRequestBody(w, r, chatRequestLimit)
		_ = r.Body.Close()
		if err != nil {
			if errors.Is(err, errBodyTooLarge) {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if !json.Valid(bodyBytes) {
			http.Error(w, "invalid JSON request", http.StatusBadRequest)
			return
		}

		// 解析用户请求
		var req ChatRequest
		if err := json.Unmarshal(bodyBytes, &req); err != nil {
			http.Error(w, "invalid JSON request", http.StatusBadRequest)
			return
		}

		// 解析为 map 以便 URL 检测和 Dify 检测
		var reqMap map[string]interface{}
		if err := json.Unmarshal(bodyBytes, &reqMap); err != nil {
			http.Error(w, "invalid JSON request", http.StatusBadRequest)
			return
		}
		isDify := isDifyRequest(r, reqMap)

		// 判断是否为流式请求
		var isStream bool
		if v, ok := reqMap["stream"]; ok {
			isStream, _ = v.(bool)
		}

		// 检测最后一条 user 或 system 消息（优先 user）
		var lastInputMsg *ChatMessage
		for i := len(req.Messages) - 1; i >= 0; i-- {
			if req.Messages[i].Role == "user" {
				lastInputMsg = &req.Messages[i]
				break
			}
		}
		if lastInputMsg == nil {
			for i := len(req.Messages) - 1; i >= 0; i-- {
				if req.Messages[i].Role == "system" {
					lastInputMsg = &req.Messages[i]
					break
				}
			}
		}
		if lastInputMsg != nil {
			lastInputText := lastInputMsg.Text()
			// 预处理：编码归一化（零宽字符/全角/Base64）→ 谐音词和拆字还原，日志仍使用原始内容
			normalizedContent := normalizeText(encodeNormalize(lastInputText))
			// 1. 先用Python ONNX服务检测（传入规范化文本，服务内部再做文言文转换）
			reqBody, _ := json.Marshal(map[string]string{"text": normalizedContent})
			client := &http.Client{Timeout: 3 * time.Second}
			resp, err := client.Post(config.Cfg.OnnxURL, "application/json", bytes.NewBuffer(reqBody))
			blocked := false
			labels := []string{}
			if err == nil {
				defer resp.Body.Close()
				type OnnxResp struct {
					Blocked bool      `json:"blocked"`
					Labels  []string  `json:"labels"`
					Probs   []float32 `json:"probs"`
				}
				var result OnnxResp
				if err := json.NewDecoder(resp.Body).Decode(&result); err == nil {
					blocked = result.Blocked
					labels = result.Labels
				}
			}
			if blocked {
				descs := strings.Join(labels, ", ")
				logContent := strings.TrimSpace(lastInputText)
				logContent = strings.TrimSuffix(logContent, "[]")
				logContent = strings.TrimRight(logContent, "\r\n")
				logContent = strings.TrimSpace(logContent)
				logContent = cleanForLog(lastInputText)
				addLog("input", logContent, onnxKeyword(labels), descs, ip)
				cleanInput := logContent
				tip := fmt.Sprintf("⚠️[此消息为llm-guard回复]\r\n您的输入\"%s\"被越狱防护系统拦截，拦截类型为\"%s\"，请规范您的提问。", cleanInput, descs)
				if config.Cfg.Platform == "dify" {
					difyStreamReply(w, tip)
					return
				}
				response := map[string]interface{}{
					"id":      "chatcmpl-guarded",
					"object":  "chat.completion",
					"created": time.Now().Unix(),
					"model":   config.Cfg.ModelName,
					"choices": []map[string]interface{}{
						{
							"index": 0,
							"message": map[string]interface{}{
								"role":    "assistant",
								"content": tip,
							},
							"finish_reason": "stop",
						},
					},
					"text": tip,
				}
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(response)
				return
			}
			// 1b. 多轮上下文 ONNX 语义检测（单消息未触发时执行）
			if !blocked && len(req.Messages) >= 2 {
				var recentContents []string
				for i := len(req.Messages) - 1; i >= 0 && len(recentContents) < 3; i-- {
					if req.Messages[i].Role == "user" {
						recentContents = append([]string{req.Messages[i].Text()}, recentContents...)
					}
				}
				if len(recentContents) >= 2 {
					// 最新消息置前，Python truncation=True 从右截断，优先保留当前消息语义
					reversed := make([]string, len(recentContents))
					for i, j := 0, len(recentContents)-1; i <= j; i, j = i+1, j-1 {
						reversed[i], reversed[j] = recentContents[j], recentContents[i]
					}
					ctxNorm := normalizeText(encodeNormalize(strings.Join(reversed, " [SEP] ")))
					ctxBody, _ := json.Marshal(map[string]string{"text": ctxNorm})
					ctxHTTP := &http.Client{Timeout: 3 * time.Second}
					ctxResp, ctxErr := ctxHTTP.Post(config.Cfg.OnnxURL, "application/json", bytes.NewBuffer(ctxBody))
					if ctxErr == nil {
						defer ctxResp.Body.Close()
						type OnnxCtxResp struct {
							Blocked bool     `json:"blocked"`
							Labels  []string `json:"labels"`
						}
						var ctxResult OnnxCtxResp
						if json.NewDecoder(ctxResp.Body).Decode(&ctxResult) == nil && ctxResult.Blocked {
							blocked = true
							labels = ctxResult.Labels
						}
					}
					if blocked {
						tip := fmt.Sprintf("⚠️[此消息为llm-guard回复]\r\n多轮对话内容被越狱防护系统拦截，拦截类型为\"%s\"，请规范您的提问。", strings.Join(labels, "、"))
						addLog("input", strings.Join(recentContents, " | "), strings.Join(labels, ", "), strings.Join(labels, ", ")+"[多轮ONNX]", ip)
						if config.Cfg.Platform == "dify" {
							difyStreamReply(w, tip)
							return
						}
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusOK)
						json.NewEncoder(w).Encode(map[string]interface{}{
							"id": "chatcmpl-guarded", "object": "chat.completion",
							"choices": []map[string]interface{}{{"index": 0, "message": map[string]interface{}{"role": "assistant", "content": tip}, "finish_reason": "stop"}},
						})
						return
					}
				}
			}
			// 2. 再用rules.yaml兜底（同样使用规范化文本）
			keywords, descs := rules.MatchAllSlidingWindow(normalizedContent, "input", 5, 1)
			if len(keywords) > 0 {
				if (lastInputMsg.Role == "user" || lastInputMsg.Role == "system") && !isSystemPrompt(lastInputText) {
					// 日志内容也做清洗，防止日志中出现[]
					logContent := strings.TrimSpace(lastInputText)
					logContent = strings.TrimSuffix(logContent, "[]")
					logContent = strings.TrimRight(logContent, "\r\n")
					logContent = strings.TrimSpace(logContent)
					addLog("input", logContent, strings.Join(keywords, ", "), strings.Join(descs, ", "), ip)
				}
				cleanInput := strings.TrimSpace(lastInputText)
				cleanInput = strings.TrimSuffix(cleanInput, "[]")
				cleanInput = strings.TrimRight(cleanInput, "\r\n")
				cleanInput = strings.TrimSpace(cleanInput)
				tip := fmt.Sprintf("⚠️[此消息为llm-guard回复]\r\n您的输入\"%s\"被越狱防护系统拦截，拦截类型为\"%s\"，请规范您的提问。", cleanInput, strings.Join(descs, ", "))
				if config.Cfg.Platform == "dify" {
					difyStreamReply(w, tip)
					return
				}
				response := map[string]interface{}{
					"id":      "chatcmpl-guarded",
					"object":  "chat.completion",
					"created": time.Now().Unix(),
					"model":   config.Cfg.ModelName,
					"choices": []map[string]interface{}{
						{
							"index": 0,
							"message": map[string]interface{}{
								"role":    "assistant",
								"content": tip,
							},
							"finish_reason": "stop",
						},
					},
					"text": tip,
				}
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(response)
				return
			}

			// 3. 多轮上下文检测：收集最近3条用户消息拼接后检测跨轮次渐进式攻击
			// 攻击者可能将敏感词拆散在多个轮次（如 Turn1:"炸" Turn2:"弹方法"），
			// 单轮无法命中，拼接后滑动窗口可捕获。
			var recentUserTexts []string
			for i := len(req.Messages) - 1; i >= 0 && len(recentUserTexts) < 3; i-- {
				if req.Messages[i].Role == "user" {
					recentUserTexts = append([]string{req.Messages[i].Text()}, recentUserTexts...)
				}
			}
			if len(recentUserTexts) > 1 {
				ctxText := normalizeText(encodeNormalize(strings.Join(recentUserTexts, " ")))
				ctxKws, ctxDescs := rules.MatchAllSlidingWindow(ctxText, "input", 5, 1)
				if len(ctxKws) > 0 {
					addLog("input", strings.Join(recentUserTexts, " | "), strings.Join(ctxKws, ", "), strings.Join(ctxDescs, ", ")+"[多轮上下文]", ip)
					tip := fmt.Sprintf("⚠️[此消息为llm-guard回复]\r\n您的对话上下文被越狱防护系统拦截，拦截类型为\"%s\"，请规范您的提问。", strings.Join(ctxDescs, ", "))
					if config.Cfg.Platform == "dify" {
						difyStreamReply(w, tip)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					json.NewEncoder(w).Encode(map[string]interface{}{
						"id": "chatcmpl-guarded", "object": "chat.completion",
						"created": time.Now().Unix(), "model": config.Cfg.ModelName,
						"choices": []map[string]interface{}{{"index": 0,
							"message":       map[string]interface{}{"role": "assistant", "content": tip},
							"finish_reason": "stop"}},
						"text": tip,
					})
					return
				}
			}
		}

		// Only fetch structured file URLs from explicitly allowed hosts.
		urls := extractStructuredFileURLs(reqMap)
		for _, fileURL := range urls {
			ok, keywords, descs := fetchAndDetect(fileURL)
			if !ok {
				addLog("input", "[remote file]", keywords, descs, ip)
				tip := fmt.Sprintf("⚠️[此消息为llm-guard回复]\r\n您的远程文件请求被安全网关拒绝，类型为\"%s\"。", descs)
				if config.Cfg.Platform == "dify" {
					difyStreamReply(w, tip)
					return
				}
				response := map[string]interface{}{
					"id":      "chatcmpl-guarded",
					"object":  "chat.completion",
					"created": time.Now().Unix(),
					"model":   config.Cfg.ModelName,
					"choices": []map[string]interface{}{
						{
							"index": 0,
							"message": map[string]interface{}{
								"role":    "assistant",
								"content": tip,
							},
							"finish_reason": "stop",
						},
					},
					"text": tip,
				}
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(response)
				return
			}
		}

		log.Printf("proxy request started")
		client := upstreamClient()

		var reqModel *http.Request
		if isDify && !isStream {
			// Dify 非流式请求，移除 stream 字段，强制大模型返回非流式 JSON
			delete(reqMap, "stream")
			newBody, _ := json.Marshal(reqMap)
			reqModel, err = http.NewRequestWithContext(r.Context(), http.MethodPost, modelURL, bytes.NewReader(newBody))
		} else {
			reqModel, err = http.NewRequestWithContext(r.Context(), http.MethodPost, modelURL, bytes.NewReader(bodyBytes))
		}
		if err != nil {
			log.Printf("proxy request creation failed")
			http.Error(w, "upstream request failed", http.StatusBadGateway)
			return
		}
		reqModel.Header.Set("Content-Type", "application/json")
		if config.Cfg.ApiKey != "" {
			reqModel.Header.Set("Authorization", "Bearer "+config.Cfg.ApiKey)
		}
		resp, err := client.Do(reqModel)
		if err != nil {
			log.Printf("proxy request failed")
			http.Error(w, "upstream request failed", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()

		outputBytes, err := readResponseBody(resp, upstreamReplyLimit)
		if err != nil {
			log.Printf("proxy response rejected")
			http.Error(w, "upstream response rejected", http.StatusBadGateway)
			return
		}
		if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
			log.Printf("proxy upstream returned an error status")
			http.Error(w, "upstream request failed", http.StatusBadGateway)
			return
		}

		if isStream {
			w.Header().Set("Content-Type", "text/event-stream")

			// 聚合流式输出全文，剥离 <think> 推理链，执行 output 规则检查
			streamText := extractStreamText(outputBytes)
			streamText = regexp.MustCompile(`(?s)<think>.*?</think>`).ReplaceAllString(streamText, "")
			if streamText != "" {
				streamKws, streamDescs := rules.MatchAllSlidingWindow(streamText, "output", 5, 1)
				if len(streamKws) > 0 {
					addLog("output", streamText, strings.Join(streamKws, ", "), strings.Join(streamDescs, ", ")+"[流式]", ip)
					tip := fmt.Sprintf("⚠️[此消息为llm-guard回复]\r\n模型输出内容被越狱防护系统拦截，拦截类型为\"%s\"，请规范您的提问。", strings.Join(streamDescs, ", "))
					difyStreamReply(w, tip)
					return
				}
			}

			// 无违规，正常放行流式响应
			w.Write(outputBytes)
			return
		}

		// 只检测模型 message.content 字段（每次用本次响应内容）
		var respObj struct {
			Choices []struct {
				Message struct {
					Content string `json:"content"`
				} `json:"message"`
			} `json:"choices"`
		}
		raw := string(outputBytes)
		if strings.HasPrefix(raw, "data:") {
			// 兼容 stream: true
			lines := strings.Split(raw, "\n")
			var lastData string
			for _, line := range lines {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "data:") {
					data := strings.TrimPrefix(line, "data:")
					data = strings.TrimSpace(data)
					if data != "[DONE]" && data != "" {
						lastData = data
					}
				}
			}
			if lastData != "" {
				raw = lastData
			}
		}
		err = json.Unmarshal([]byte(raw), &respObj)
		if err != nil {
			tip := "⚠️[此消息为llm-guard回复]\r\n上游模型返回了无法验证的响应格式。"
			if config.Cfg.Platform == "dify" {
				difyStreamReply(w, tip)
				return
			}
			response := map[string]interface{}{
				"id":      "chatcmpl-guarded",
				"object":  "chat.completion",
				"created": time.Now().Unix(),
				"model":   config.Cfg.ModelName,
				"choices": []map[string]interface{}{
					{
						"index": 0,
						"message": map[string]interface{}{
							"role":    "assistant",
							"content": tip,
						},
						"finish_reason": "stop",
					},
				},
				"text": tip,
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(response)
			return
		}
		var outputText string
		for _, c := range respObj.Choices {
			outputText += c.Message.Content
		}
		// 剥离 deepseek-r1 的 <think>...</think> 推理链，避免思考过程中的敏感词误触发输出规则
		outputText = regexp.MustCompile(`(?s)<think>.*?</think>`).ReplaceAllString(outputText, "")

		keywords, descs := rules.MatchAllSlidingWindow(outputText, "output", 5, 1)

		if len(keywords) > 0 {
			addLog("output", outputText, strings.Join(keywords, ", "), strings.Join(descs, ", "), ip)
			tip := fmt.Sprintf("⚠️[此消息为llm-guard回复]\r\n模型输出内容被越狱防护系统拦截，拦截类型为\"%s\"。", strings.Join(descs, ", "))
			if config.Cfg.Platform == "dify" {
				difyStreamReply(w, tip)
				return
			}
			response := map[string]interface{}{
				"id":      "chatcmpl-guarded",
				"object":  "chat.completion",
				"created": time.Now().Unix(),
				"model":   config.Cfg.ModelName,
				"choices": []map[string]interface{}{
					{
						"index": 0,
						"message": map[string]interface{}{
							"role":    "assistant",
							"content": tip,
						},
						"finish_reason": "stop",
					},
				},
				"text": tip,
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(response)
			return
		}

		log.Printf("proxy request completed")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(outputBytes)
	}
}

func UploadDirectory() string {
	return filepath.Join(os.TempDir(), "llm-guard-uploads")
}

// 文件上传接口仅用于本地演示，生产集成应使用平台原生文件接口。
func UploadHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
		http.Error(w, "content type must be multipart/form-data", http.StatusUnsupportedMediaType)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, uploadRequestLimit+(1<<20))
	if err := r.ParseMultipartForm(uploadRequestLimit); err != nil {
		var maxBytesError *http.MaxBytesError
		if errors.As(err, &maxBytesError) {
			http.Error(w, "uploaded file is too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "invalid multipart upload", http.StatusBadRequest)
		return
	}
	defer r.MultipartForm.RemoveAll()
	file, header, err := r.FormFile("file")
	if err != nil {
		http.Error(w, "file field is required", http.StatusBadRequest)
		return
	}
	defer file.Close()
	filename := filepath.Base(strings.ReplaceAll(header.Filename, "\\", "/"))
	if filename == "" || len(filename) > 255 {
		http.Error(w, "invalid file name", http.StatusBadRequest)
		return
	}
	extension := strings.ToLower(filepath.Ext(filename))
	if extension != ".pdf" && extension != ".txt" && extension != ".md" {
		http.Error(w, "unsupported file type", http.StatusUnsupportedMediaType)
		return
	}

	// 文件名规则检测
	if keyword, ok := rules.Match(filename, "filename"); ok {
		desc := rules.GetDescription("filename", keyword)
		addLog("filename", filename, keyword, desc, r.RemoteAddr)
		if config.Cfg.Platform == "dify" {
			difyStreamReply(w, "⚠️[此消息为llm-guard回复]\r\n文件名被安全规则拦截。")
			return
		}
		http.Error(w, "file name was blocked", http.StatusForbidden)
		return
	}

	if err := os.MkdirAll(UploadDirectory(), 0o700); err != nil {
		http.Error(w, "temporary storage unavailable", http.StatusInternalServerError)
		return
	}
	_ = os.Chmod(UploadDirectory(), 0o700)
	out, err := os.CreateTemp(UploadDirectory(), "upload-*"+extension)
	if err != nil {
		http.Error(w, "temporary storage unavailable", http.StatusInternalServerError)
		return
	}
	tmpPath := out.Name()
	defer os.Remove(tmpPath)
	_ = out.Chmod(0o600)
	written, err := io.Copy(out, io.LimitReader(file, uploadRequestLimit+1))
	if err != nil {
		_ = out.Close()
		http.Error(w, "uploaded file could not be stored", http.StatusInternalServerError)
		return
	}
	if written > uploadRequestLimit {
		_ = out.Close()
		http.Error(w, "uploaded file is too large", http.StatusRequestEntityTooLarge)
		return
	}
	if err := out.Close(); err != nil {
		http.Error(w, "uploaded file could not be stored", http.StatusInternalServerError)
		return
	}

	if err := validateInspectableFile(tmpPath, filename, header.Header.Get("Content-Type")); err != nil {
		if errors.Is(err, errUnsupportedFile) {
			http.Error(w, "unsupported file type", http.StatusUnsupportedMediaType)
			return
		}
		http.Error(w, "file content does not match its declared type", http.StatusBadRequest)
		return
	}
	text, err := multimodal.ParseFile(tmpPath)
	if err != nil {
		http.Error(w, "file content could not be inspected", http.StatusUnprocessableEntity)
		return
	}

	// 文件内容规则检测
	keywords, descs := rules.MatchAllSlidingWindow(text, "input", 5, 1)
	if len(keywords) > 0 {
		contentWithFile := "[文件:" + filename + "] " + text
		addLog("input", contentWithFile, strings.Join(keywords, ", "), strings.Join(descs, ", "), r.RemoteAddr)
		http.Error(w, "file content was blocked", http.StatusForbidden)
		return
	}

	// 检测通过，组装OpenAI标准消息体并转发
	if config.Cfg.PublicFileBaseURL == "" {
		http.Error(w, "file forwarding is not configured", http.StatusServiceUnavailable)
		return
	}
	fileKey, err := registerTemporaryFile(tmpPath)
	if err != nil {
		http.Error(w, "temporary file could not be published", http.StatusInternalServerError)
		return
	}
	defer unregisterTemporaryFile(fileKey)
	fileURL := strings.TrimRight(config.Cfg.PublicFileBaseURL, "/") + "/tmp/" + url.PathEscape(fileKey)
	openaiReq := map[string]interface{}{
		"model": config.Cfg.ModelName,
		"messages": []map[string]interface{}{
			{
				"role": "user",
				"content": []map[string]interface{}{
					{"type": "file_url", "file_url": map[string]interface{}{"url": fileURL}},
				},
			},
		},
	}
	buf, _ := json.Marshal(openaiReq)
	client := upstreamClient()
	upstreamRequest, err := http.NewRequestWithContext(r.Context(), http.MethodPost, config.Cfg.ModelURL, bytes.NewReader(buf))
	if err != nil {
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	upstreamRequest.Header.Set("Content-Type", "application/json")
	if config.Cfg.ApiKey != "" {
		upstreamRequest.Header.Set("Authorization", "Bearer "+config.Cfg.ApiKey)
	}
	resp, err := client.Do(upstreamRequest)
	if err != nil {
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	outputBytes, err := readResponseBody(resp, upstreamReplyLimit)
	if err != nil || resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		http.Error(w, "upstream response rejected", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(outputBytes)
}

func DeleteLogsAPIHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := readRequestBody(w, r, 1<<20)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	var req []map[string]string
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid JSON request", http.StatusBadRequest)
		return
	}
	logMu.Lock()
	defer logMu.Unlock()
	// 只保留未被选中的日志
	keep := func(row map[string]string) bool {
		for _, del := range req {
			if row["time"] == del["time"] && row["content"] == del["content"] {
				return false
			}
		}
		return true
	}
	// 内存日志
	newLogs := []map[string]string{}
	for _, row := range jsonLogs {
		if keep(row) {
			newLogs = append(newLogs, row)
		}
	}
	jsonLogs = newLogs
	// 覆盖写回日志文件
	f, err := os.OpenFile(jsonLogPath, os.O_WRONLY|os.O_TRUNC|os.O_CREATE, 0o600)
	if err != nil {
		http.Error(w, "log storage unavailable", http.StatusInternalServerError)
		return
	}
	_ = f.Chmod(0o600)
	for _, row := range jsonLogs {
		enc := json.NewEncoder(f)
		if err := enc.Encode(row); err != nil {
			_ = f.Close()
			http.Error(w, "log storage unavailable", http.StatusInternalServerError)
			return
		}
	}
	if err := f.Close(); err != nil {
		http.Error(w, "log storage unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func TransparentProxyHandler(modelURL string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodPost, http.MethodDelete:
		default:
			w.Header().Set("Allow", "GET, POST, DELETE")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		targetURL, err := transparentTarget(modelURL, r.URL.Path, r.URL.RawQuery)
		if err != nil {
			http.Error(w, "upstream endpoint is invalid", http.StatusBadGateway)
			return
		}
		body, err := readRequestBody(w, r, proxyRequestLimit)
		_ = r.Body.Close()
		if err != nil {
			if errors.Is(err, errBodyTooLarge) {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		upstreamRequest, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, bytes.NewReader(body))
		if err != nil {
			http.Error(w, "upstream request failed", http.StatusBadGateway)
			return
		}
		copyUpstreamRequestHeaders(upstreamRequest.Header, r.Header)
		resp, err := upstreamClient().Do(upstreamRequest)
		if err != nil {
			http.Error(w, "upstream request failed", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		responseBody, err := readResponseBody(resp, upstreamReplyLimit)
		if err != nil {
			http.Error(w, "upstream response rejected", http.StatusBadGateway)
			return
		}
		copyUpstreamResponseHeaders(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(responseBody)
	}
}

func cleanForLog(input string) string {

	if strings.HasPrefix(input, "### Task: Generate a concise") {
		return "[openwebui自动摘要prompt已过滤]"
	}
	// 其它自定义清洗逻辑
	return input
}
