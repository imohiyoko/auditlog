package webhook

import (
	"crypto/hmac"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

// SignV1 は「t=<UNIX 秒>,v1=<hex(HMAC-SHA256(secret, "<t>." + body))>」を返す。
// iam の X-IAM-Signature、billing の Billing-Signature の値。
func SignV1(secret []byte, t time.Time, body []byte) string {
	ts := strconv.FormatInt(t.Unix(), 10)
	return "t=" + ts + ",v1=" + hex.EncodeToString(mac(secret, []byte(ts), []byte("."), body))
}

// VerifyV1 は SignV1 の形のヘッダーの値を確かめる。v1 が複数あれば（送り手の鍵の入れ替え）、
// どれか 1 つが secrets のどれかと合えば受け付ける。
func VerifyV1(header string, body []byte, secrets [][]byte, o Options) error {
	var ts string
	var seen bool // t が来たか（値が空でも 1 つと数える）
	var sigs [][]byte
	for part := range strings.SplitSeq(header, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch k {
		case "t":
			if seen {
				return ErrInvalid // 時刻が 2 つあるものは、どちらで確かめたかが曖昧になる
			}
			ts, seen = v, true
		case "v1":
			if b, err := hex.DecodeString(v); err == nil && len(b) == 32 {
				sigs = append(sigs, b)
			}
		}
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || ts != strconv.FormatInt(sec, 10) || len(sigs) == 0 {
		return ErrInvalid
	}
	if !match(sigs, secrets, []byte(ts), []byte("."), body) {
		return ErrInvalid
	}
	// 署名が合ってから時刻を見る（合わない要求に、時刻の幅を教えない）
	return o.check(time.Unix(sec, 0))
}

// match は、sigs のどれかが secrets のどれかの HMAC と合うかを返す。
func match(sigs [][]byte, secrets [][]byte, parts ...[]byte) bool {
	for _, s := range secrets {
		if len(s) == 0 {
			continue // 空の鍵では、だれでも署名できてしまう
		}
		want := mac(s, parts...)
		for _, got := range sigs {
			if hmac.Equal(got, want) {
				return true
			}
		}
	}
	return false
}
