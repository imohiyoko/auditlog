package ssf

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Send は 1 つの SET を push（RFC 8935）で送る。done は待ちから外してよいか（届いた、または受け手が受けないと答えた）。
// msg は届かなかったか受けなかった理由（届けば空）。client が nil なら、30 秒で諦めてリダイレクトを追わないクライアントを使う。
func Send(ctx context.Context, client *http.Client, url, pushToken, set string) (done bool, msg string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(set))
	if err != nil {
		return true, err.Error()
	}
	req.Header.Set("Content-Type", "application/secevent+jwt")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+pushToken)
	if client == nil {
		client = defaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, err.Error()
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return true, ""
	case resp.StatusCode == http.StatusBadRequest:
		// RFC 8935 2.3：受け手がこの SET を受けない。送り直しても同じ。
		var e struct {
			Err         string `json:"err"`
			Description string `json:"description"`
		}
		_ = json.Unmarshal(body, &e)
		return true, fmt.Sprintf("rejected: %s %s", e.Err, e.Description)
	default:
		return false, fmt.Sprintf("%d %s", resp.StatusCode, bytes.TrimSpace(body))
	}
}

var defaultClient = &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// Backoff は attempts 回送れなかった SET を、次に送るまで待つ時間（10 秒から倍にして、1 時間まで）。
func Backoff(attempts int) time.Duration {
	d := 10 * time.Second
	for i := 0; i < attempts && d < time.Hour; i++ {
		d *= 2
	}
	return min(d, time.Hour)
}
