package webhook

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Standard Webhooks のヘッダー。
const (
	HeaderID        = "webhook-id"
	HeaderTimestamp = "webhook-timestamp"
	HeaderSignature = "webhook-signature"
)

const secretPrefix = "whsec_"

// ParseSecret は Standard Webhooks の鍵（"whsec_" + base64）を読む。"whsec_" は無くてもよい。
// 24 バイトより短い鍵は受け付けない（仕様の推奨は 24〜64 バイト）。
func ParseSecret(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, secretPrefix))
	if err != nil {
		return nil, errors.New("webhook: secret is not base64")
	}
	if len(b) < 24 || len(b) > 64 {
		return nil, errors.New("webhook: secret must be 24 to 64 bytes")
	}
	return b, nil
}

// NewSecret は新しい鍵を "whsec_" + base64 の形で作る（32 バイト）。
func NewSecret() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // crypto/rand.Read は失敗しない（Go 1.24 から）
	return secretPrefix + base64.StdEncoding.EncodeToString(b)
}

// Sign は Standard Webhooks の 3 つのヘッダーを h に付ける。id は Webhook ごとに 1 つの値で、
// やり直して送るときも同じものを使う（受け手が重複を捨てるのに使う）。
func Sign(h http.Header, secret []byte, id string, t time.Time, body []byte) {
	ts := strconv.FormatInt(t.Unix(), 10)
	h.Set(HeaderID, id)
	h.Set(HeaderTimestamp, ts)
	h.Set(HeaderSignature, "v1,"+base64.StdEncoding.EncodeToString(mac(secret, []byte(id), []byte("."), []byte(ts), []byte("."), body)))
}

// Verify は Standard Webhooks のヘッダーを確かめ、webhook-id を返す。webhook-signature に
// 空白で区切った署名が複数あれば、どれか 1 つが secrets のどれかと合えば受け付ける。
// "v1" ではない署名（非対称の "v1a" など）は読み飛ばす。
func Verify(h http.Header, body []byte, secrets [][]byte, o Options) (id string, err error) {
	id, ts := h.Get(HeaderID), h.Get(HeaderTimestamp)
	sec, err := strconv.ParseInt(ts, 10, 64)
	if id == "" || err != nil || ts != strconv.FormatInt(sec, 10) {
		return "", ErrInvalid
	}
	var sigs [][]byte
	for part := range strings.FieldsSeq(h.Get(HeaderSignature)) {
		v, s, ok := strings.Cut(part, ",")
		if !ok || v != "v1" {
			continue
		}
		if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == 32 {
			sigs = append(sigs, b)
		}
	}
	if len(sigs) == 0 || !match(sigs, secrets, []byte(id), []byte("."), []byte(ts), []byte("."), body) {
		return "", ErrInvalid
	}
	if err := o.check(time.Unix(sec, 0)); err != nil {
		return "", err
	}
	return id, nil
}
