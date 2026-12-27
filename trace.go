package auditlog

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"regexp"
	"strings"
)

// W3C Trace Context（https://www.w3.org/TR/trace-context/）のうち、操作ログをつなぐのに要る分だけを扱う。

// TraceparentHeader は要求のヘッダーの名前。
const TraceparentHeader = "Traceparent"

type traceKey struct{}

// WithTraceID は trace-id を ctx に入れる。形の合わないものは入れない。
func WithTraceID(ctx context.Context, id string) context.Context {
	if !validHex(id, 32) {
		return ctx
	}
	return context.WithValue(ctx, traceKey{}, id)
}

// TraceID は ctx の trace-id。無ければ空。
func TraceID(ctx context.Context) string {
	id, _ := ctx.Value(traceKey{}).(string)
	return id
}

// NewTraceID は新しい trace-id を作る。
func NewTraceID() string { return randomHex(16) }

var traceparentRE = regexp.MustCompile(`^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}(-.*)?$`)

// ParseTraceparent は traceparent の値から trace-id を取り出す。形が合わなければ false（新しく作る）。
//
// 値は呼び出し元が自由に書ける。記録をつなぐ目印にだけ使い、認可やほかの判断に使わない。
func ParseTraceparent(v string) (string, bool) {
	m := traceparentRE.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil || m[1] == "ff" || (m[1] == "00" && m[4] != "") || !validHex(m[2], 32) || !validHex(m[3], 16) {
		return "", false
	}
	return m[2], true
}

// Traceparent は、ctx の trace-id を次のサービスに渡す traceparent の値。trace-id が無ければ空。
func Traceparent(ctx context.Context) string {
	id := TraceID(ctx)
	if id == "" {
		return ""
	}
	return "00-" + id + "-" + randomHex(8) + "-00"
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // 失敗しない（Go 1.24 以降は、乱数を読めなければプログラムを止める）
	return hex.EncodeToString(b)
}

// validHex は、小文字の 16 進 n 桁で、すべて 0 でないか。
func validHex(s string, n int) bool {
	return len(s) == n && strings.Trim(s, "0123456789abcdef") == "" && strings.Trim(s, "0") != ""
}
