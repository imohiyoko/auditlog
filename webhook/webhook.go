// Package webhook は、Webhook の本文に署名を付け、受け取った署名を確かめる。
//
// 2 つの形を持つ。
//
//   - Standard Webhooks（https://www.standardwebhooks.com/）。新しく作る Webhook はこちらにする。
//     ヘッダーは webhook-id・webhook-timestamp・webhook-signature。
//   - 「t=<UNIX 秒>,v1=<16 進の HMAC-SHA256>」の 1 行（Stripe と同じ形）。iam の X-IAM-Signature や
//     billing の Billing-Signature がこれで、受け手がいるので残す。
//
// どちらも、時刻が今から離れすぎた署名は受け付けない（既定は前後 5 分）。鍵の入れ替えの間は、
// 古い鍵と新しい鍵の両方を渡せば、どちらかで署名されたものを受け付ける。
//
// 同じ Webhook を 2 度受け取ることはある（送り手のやり直し）。重複を捨てるのは受け手の役目で、
// Standard Webhooks なら webhook-id、v1 なら本文の ID で見分ける。
package webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"time"
)

// ErrInvalid は、署名が無い・形が違う・どの鍵とも合わないこと。理由は呼び出し側に返すが、
// 送り手にはどれかを伝えない（推測の手がかりにしない）。
var ErrInvalid = errors.New("webhook: invalid signature")

// ErrExpired は、署名の時刻が今から許す幅より離れていること（古い要求の再送を防ぐ）。
var ErrExpired = errors.New("webhook: timestamp outside tolerance")

// DefaultTolerance は、署名の時刻と今との差として許す幅の既定。
const DefaultTolerance = 5 * time.Minute

// Options は確かめ方。
type Options struct {
	// Tolerance は、署名の時刻と今との差として許す幅。0 なら DefaultTolerance。
	Tolerance time.Duration
	// Now は今の時刻。nil なら time.Now。
	Now func() time.Time
}

func (o Options) check(t time.Time) error {
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	tol := o.Tolerance
	if tol <= 0 {
		tol = DefaultTolerance
	}
	if d := now().Sub(t); d > tol || d < -tol {
		return ErrExpired
	}
	return nil
}

func mac(key []byte, parts ...[]byte) []byte {
	m := hmac.New(sha256.New, key)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}
