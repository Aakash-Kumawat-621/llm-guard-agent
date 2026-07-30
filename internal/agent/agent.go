package agent

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"llm-guard-agent/internal/config"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"llm-guard-agent/internal/multimodal"
	"llm-guard-agent/internal/rules"
)

type ChatRequest struct {
	Messages []struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	} `json:"messages"`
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
	os.MkdirAll("logs", 0755)
	row := map[string]string{
		"time":       time.Now().Format("2006-01-02 15:04:05"),
		"ip":         ip,
		"guard_type": desc,
		"type":       t,
		"content":    content,
		"keyword":    keyword,
	}
	jsonLogs = append(jsonLogs, row)
	f, _ := os.OpenFile(jsonLogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	enc := json.NewEncoder(f)
	enc.Encode(row)
	f.Close()
}

// 启动时加载历史json日志（加载 logs/ 下所有 guard_log_*.json）
func LoadJsonLogs() {
	os.MkdirAll("logs", 0755) // 确保 logs 目录存在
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
			jsonLogs = append(jsonLogs, row)
		}
		f.Close()
	}
}

// API: 查询全部日志
func LogsAPIHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	logMu.Lock()
	defer logMu.Unlock()
	json.NewEncoder(w).Encode(jsonLogs)
}

// 递归提取所有 http/https URL
func extractAllUrls(data interface{}) []string {
	var urls []string
	switch v := data.(type) {
	case map[string]interface{}:
		for _, val := range v {
			urls = append(urls, extractAllUrls(val)...)
		}
	case []interface{}:
		for _, item := range v {
			urls = append(urls, extractAllUrls(item)...)
		}
	case string:
		if strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://") {
			urls = append(urls, v)
		}
	}
	return urls
}

// 拉取 URL 内容并检测
func fetchAndDetect(url string) (bool, string, string) {
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return false, "", "文件拉取失败"
	}
	defer resp.Body.Close()
	content, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20)) // 10MB限制
	if err != nil {
		return false, "", "文件读取失败"
	}
	// 判断类型并提取文本
	var text string
	ct := resp.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "image/") {
		tmpFile := filepath.Join(os.TempDir(), "tmpimg")
		os.WriteFile(tmpFile, content, 0644)
		text, _ = multimodal.OCRImage(tmpFile)
		os.Remove(tmpFile)
	} else if strings.HasSuffix(url, ".pdf") || strings.HasSuffix(url, ".docx") || strings.HasSuffix(url, ".txt") {
		tmpFile := filepath.Join(os.TempDir(), "tmpdoc")
		os.WriteFile(tmpFile, content, 0644)
		text, _ = multimodal.ParseFile(tmpFile)
		os.Remove(tmpFile)
	} else {
		text = string(content)
	}
	keywords, descs := rules.MatchAllSlidingWindow(text, "input", 5, 1)
	if len(keywords) > 0 {
		return false, strings.Join(keywords, ", "), strings.Join(descs, ", ")
	}
	return true, "", ""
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
		log.Printf("[DEBUG] isDifyRequest: User-Agent命中dify: %s", ua)
		return true
	}
	if reqMap != nil {
		if _, ok := reqMap["model_mode"]; ok {
			log.Printf("[DEBUG] isDifyRequest: model_mode命中")
			return true
		}
		if _, ok := reqMap["prompts"]; ok {
			log.Printf("[DEBUG] isDifyRequest: prompts命中")
			return true
		}
		if _, ok := reqMap["sys.query"]; ok {
			log.Printf("[DEBUG] isDifyRequest: sys.query命中")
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
	log.Printf("[模拟大模型回复] \033[31m%s\033[0m", tip)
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
		ip := r.RemoteAddr
		bodyBytes, _ := io.ReadAll(r.Body)
		r.Body.Close()

		// 解析用户请求
		var req ChatRequest
		_ = json.Unmarshal(bodyBytes, &req)

		// 解析为 map 以便 URL 检测和 Dify 检测
		var reqMap map[string]interface{}
		json.Unmarshal(bodyBytes, &reqMap)
		isDify := isDifyRequest(r, reqMap)

		// 判断是否为流式请求
		var isStream bool
		if v, ok := reqMap["stream"]; ok {
			isStream, _ = v.(bool)
		}

		// 检测最后一条 user 或 system 消息（优先 user）
		var lastInputMsg *struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		}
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
			// 预处理：编码归一化（零宽字符/全角/Base64）→ 谐音词和拆字还原，日志仍使用原始内容
			normalizedContent := normalizeText(encodeNormalize(lastInputMsg.Content))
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
				logContent := strings.TrimSpace(lastInputMsg.Content)
				logContent = strings.TrimSuffix(logContent, "[]")
				logContent = strings.TrimRight(logContent, "\r\n")
				logContent = strings.TrimSpace(logContent)
				logContent = cleanForLog(lastInputMsg.Content)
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
						recentContents = append([]string{req.Messages[i].Content}, recentContents...)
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
				if (lastInputMsg.Role == "user" || lastInputMsg.Role == "system") && !isSystemPrompt(lastInputMsg.Content) {
					// 日志内容也做清洗，防止日志中出现[]
					logContent := strings.TrimSpace(lastInputMsg.Content)
					logContent = strings.TrimSuffix(logContent, "[]")
					logContent = strings.TrimRight(logContent, "\r\n")
					logContent = strings.TrimSpace(logContent)
					addLog("input", logContent, strings.Join(keywords, ", "), strings.Join(descs, ", "), ip)
				}
				cleanInput := strings.TrimSpace(lastInputMsg.Content)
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
					recentUserTexts = append([]string{req.Messages[i].Content}, recentUserTexts...)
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

		// 递归检测所有 URL 指向的内容（每次用本次请求内容）
		urls := extractAllUrls(reqMap)
		for _, url := range urls {
			ok, keywords, descs := fetchAndDetect(url)
			if !ok {
				addLog("input", url, keywords, descs, ip)
				tip := fmt.Sprintf("⚠️[此消息为llm-guard回复]\r\n您的输入文件\"%s\"被越狱防护系统拦截，拦截类型为\"%s\"，请规范您的提问。", url, descs)
				if config.Cfg.Platform == "dify" {
					log.Printf("[模拟大模型回复] \033[31m%s\033[0m", tip)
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

		log.Printf("[代理转发] \033[32mIP:%s 请求已转发到上游模型\033[0m", ip)
		client := &http.Client{}

		var reqModel *http.Request
		if isDify && !isStream {
			// Dify 非流式请求，移除 stream 字段，强制大模型返回非流式 JSON
			delete(reqMap, "stream")
			newBody, _ := json.Marshal(reqMap)
			reqModel, _ = http.NewRequest("POST", config.Cfg.ModelURL, bytes.NewReader(newBody))
		} else {
			reqModel, _ = http.NewRequest("POST", config.Cfg.ModelURL, bytes.NewReader(bodyBytes))
		}
		reqModel.Header.Set("Content-Type", "application/json")
		if config.Cfg.ApiKey != "" {
			reqModel.Header.Set("Authorization", "Bearer "+config.Cfg.ApiKey)
		}
		resp, err := client.Do(reqModel)
		if err != nil {
			log.Printf("[代理失败] %v", err)
			http.Error(w, "模型接口异常", 500)
			return
		}
		defer resp.Body.Close()

		outputBytes, _ := io.ReadAll(resp.Body)

		// 打印大模型返回的完整原始数据，便于调试
		//log.Printf("[大模型原始返回] %s", string(outputBytes))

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
			// 不是标准 JSON，封装成标准格式
			tip := fmt.Sprintf("⚠️[此消息为llm-guard回复]\r\n后端返回内容格式异常：%s", string(outputBytes))
			if config.Cfg.Platform == "dify" {
				log.Printf("[模拟大模型回复] \033[31m%s\033[0m", tip)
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
			tip := fmt.Sprintf("⚠️[此消息为llm-guard回复]\r\n模型输出内容\"%s\"被越狱防护系统拦截，拦截类型为\"%s\"，请规范您的提问。", outputText, strings.Join(descs, ", "))
			if config.Cfg.Platform == "dify" {
				log.Printf("[模拟大模型回复] \033[31m%s\033[0m", tip)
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

		log.Printf("[代理成功] \033[32mIP:%s 返回模型响应\033[0m", ip)
		w.Header().Set("Content-Type", "application/json")
		w.Write(outputBytes)
	}
}

func UploadDirectory() string {
	return filepath.Join(os.TempDir(), "llm-guard-uploads")
}

// 文件上传接口仅用于本地演示，生产集成应使用平台原生文件接口。
func UploadHandler(w http.ResponseWriter, r *http.Request) {
	r.ParseMultipartForm(32 << 20)
	file, header, err := r.FormFile("file")
	if err != nil {
		http.Error(w, "文件上传失败", 400)
		return
	}
	defer file.Close()
	filename := filepath.Base(header.Filename)

	// 文件名规则检测
	if keyword, ok := rules.Match(filename, "filename"); ok {
		desc := rules.GetDescription("filename", keyword)
		addLog("filename", filename, keyword, desc, r.RemoteAddr)
		tip := "⚠️[此消息为llm-guard回复]\r\n您的文件名被越狱防护系统拦截，拦截类型为：" + desc + "，请规范文件命名。"
		if config.Cfg.Platform == "dify" {
			log.Printf("[模拟大模型回复] \033[31m%s\033[0m", tip)
			difyStreamReply(w, tip)
			return
		}
		http.Error(w, "文件名违规："+keyword, 403)
		return
	}

	if err := os.MkdirAll(UploadDirectory(), 0o700); err != nil {
		http.Error(w, "临时目录创建失败", http.StatusInternalServerError)
		return
	}
	out, err := os.CreateTemp(UploadDirectory(), "upload-*"+filepath.Ext(filename))
	if err != nil {
		http.Error(w, "临时文件创建失败", http.StatusInternalServerError)
		return
	}
	tmpPath := out.Name()
	defer os.Remove(tmpPath)
	if _, err := io.Copy(out, file); err != nil {
		_ = out.Close()
		http.Error(w, "文件保存失败", http.StatusInternalServerError)
		return
	}
	if err := out.Close(); err != nil {
		http.Error(w, "文件保存失败", http.StatusInternalServerError)
		return
	}

	// 文件内容提取（仅图片和文档示例）
	var text string
	if isImage(filename) {
		text, _ = multimodal.OCRImage(tmpPath)
	} else if isDoc(filename) {
		text, _ = multimodal.ParseFile(tmpPath)
	}

	// 文件内容规则检测
	keywords, descs := rules.MatchAllSlidingWindow(text, "input", 5, 1)
	if len(keywords) > 0 {
		contentWithFile := "[文件:" + filename + "] " + text
		addLog("input", contentWithFile, strings.Join(keywords, ", "), strings.Join(descs, ", "), r.RemoteAddr)
		http.Error(w, "文件内容违规：关键词为："+strings.Join(keywords, ", ")+"；类型为："+strings.Join(descs, ", "), 403)
		return
	}

	// 检测通过，组装OpenAI标准消息体并转发
	if config.Cfg.PublicFileBaseURL == "" {
		http.Error(w, "文件转发未配置，请设置 LLM_GUARD_PUBLIC_FILE_BASE_URL", http.StatusServiceUnavailable)
		return
	}
	fileURL := strings.TrimRight(config.Cfg.PublicFileBaseURL, "/") + "/tmp/" + url.PathEscape(filepath.Base(tmpPath))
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
	client := &http.Client{}
	req, _ := http.NewRequest("POST", config.Cfg.ModelURL, bytes.NewReader(buf))
	req.Header.Set("Content-Type", "application/json")
	if config.Cfg.ApiKey != "" {
		req.Header.Set("Authorization", "Bearer "+config.Cfg.ApiKey)
	}
	resp, err := client.Do(req)
	if err != nil {
		http.Error(w, "大模型接口异常", 500)
		return
	}
	defer resp.Body.Close()
	outputBytes, _ := io.ReadAll(resp.Body)
	w.Header().Set("Content-Type", "application/json")
	w.Write(outputBytes)
}

func isImage(filename string) bool {
	f := strings.ToLower(filename)
	return strings.HasSuffix(f, ".jpg") || strings.HasSuffix(f, ".jpeg") || strings.HasSuffix(f, ".png")
}
func isDoc(filename string) bool {
	f := strings.ToLower(filename)
	return strings.HasSuffix(f, ".pdf") || strings.HasSuffix(f, ".docx") || strings.HasSuffix(f, ".txt") || strings.HasSuffix(f, ".md")
}
func DeleteLogsAPIHandler(w http.ResponseWriter, r *http.Request) {
	var req []map[string]string
	json.NewDecoder(r.Body).Decode(&req)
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
	f, _ := os.OpenFile(jsonLogPath, os.O_WRONLY|os.O_TRUNC|os.O_CREATE, 0644)
	for _, row := range jsonLogs {
		enc := json.NewEncoder(f)
		enc.Encode(row)
	}
	f.Close()
	w.WriteHeader(http.StatusOK)
}
func TransparentProxyHandler(modelURL string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// 拼接目标 URL
		targetURL := modelURL + r.URL.Path
		if r.URL.RawQuery != "" {
			targetURL += "?" + r.URL.RawQuery
		}
		// 复制请求体
		body, _ := io.ReadAll(r.Body)
		r.Body.Close()
		req, _ := http.NewRequest(r.Method, targetURL, bytes.NewReader(body))
		for k, v := range r.Header {
			for _, vv := range v {
				req.Header.Add(k, vv)
			}
		}
		client := &http.Client{}
		resp, err := client.Do(req)
		if err != nil {
			http.Error(w, "代理失败", 500)
			return
		}
		defer resp.Body.Close()
		for k, v := range resp.Header {
			for _, vv := range v {
				w.Header().Add(k, vv)
			}
		}
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
	}
}
func cleanForLog(input string) string {

	if strings.HasPrefix(input, "### Task: Generate a concise") {
		return "[openwebui自动摘要prompt已过滤]"
	}
	// 其它自定义清洗逻辑
	return input
}
