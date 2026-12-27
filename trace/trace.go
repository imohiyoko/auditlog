// Package trace は、1 つの要求がサービスをまたいでも変わらない trace-id を扱う。
//
// W3C Trace Context（https://www.w3.org/TR/trace-context/）のうち、記録をつなぐのに要る分だけを扱う。
package trace

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"regexp"
	"strings"
)

// Header は要求のヘッダーの名前。
const Header = "Traceparent"

type traceKey struct{}

// WithID は trace-id を ctx に入れる。形の合わないものは入れない。
func WithID(ctx context.Context, id string) context.Context {
	if !validHex(id, 32) {
		return ctx
	}
	return context.WithValue(ctx, traceKey{}, id)
}

// ID は ctx の trace-id。無ければ空。
func ID(ctx context.Context) string {
	id, _ := ctx.Value(traceKey{}).(string)
	return id
}

// NewID は新しい trace-id を作る。
func NewID() string { return randomHex(16) }

var traceparentRE = regexp.MustCompile(`^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}(-.*)?$`)

// Parse は traceparent の値から trace-id を取り出す。形が合わなければ false（新しく作る）。
//
// 値は呼び出し元が自由に書ける。記録をつなぐ目印にだけ使い、認可やほかの判断に使わない。
func Parse(v string) (string, bool) {
	m := traceparentRE.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil || m[1] == "ff" || (m[1] == "00" && m[4] != "") || !validHex(m[2], 32) || !validHex(m[3], 16) {
		return "", false
	}
	return m[2], true
}

// Parent は、ctx の trace-id を次のサービスに渡す traceparent の値。trace-id が無ければ空。
func Parent(ctx context.Context) string {
	id := ID(ctx)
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
