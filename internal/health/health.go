package health

import (
	"encoding/json"
	"net/http"
	"time"
)

func Handler(onnxHealthURL string) http.HandlerFunc {
	client := &http.Client{Timeout: 2 * time.Second}

	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "method_not_allowed"})
			return
		}

		resp, err := client.Get(onnxHealthURL)
		if err != nil || resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
			if resp != nil {
				_ = resp.Body.Close()
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"status": "degraded",
				"onnx":   "unavailable",
			})
			return
		}
		_ = resp.Body.Close()
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status": "ok",
			"onnx":   "ok",
		})
	}
}
