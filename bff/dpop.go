package bff

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"time"
)

// DPoPKey は、トークンを結び付ける鍵（RFC 9449）。画面のセッションごとに作り、セッションと一緒に保存する。
// 鍵を持たない人には、盗んだトークンを使えない。
type DPoPKey struct {
	key *ecdsa.PrivateKey
}

// NewDPoPKey は P-256 の鍵を作る。
func NewDPoPKey() (*DPoPKey, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &DPoPKey{k}, nil
}

// MarshalBinary は鍵を PKCS #8 にする（保存用。秘密なので封をして保存する）。
func (k *DPoPKey) MarshalBinary() ([]byte, error) { return x509.MarshalPKCS8PrivateKey(k.key) }

// UnmarshalBinary は MarshalBinary の形を読む。
func (k *DPoPKey) UnmarshalBinary(b []byte) error {
	p, err := x509.ParsePKCS8PrivateKey(b)
	if err != nil {
		return err
	}
	ec, ok := p.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		return errors.New("bff: DPoP key must be a P-256 key")
	}
	k.key = ec
	return nil
}

func (k *DPoPKey) jwk() map[string]string {
	raw, _ := k.key.PublicKey.Bytes() // 0x04 || X || Y
	return map[string]string{
		"kty": "EC", "crv": "P-256",
		"x": base64.RawURLEncoding.EncodeToString(raw[1:33]),
		"y": base64.RawURLEncoding.EncodeToString(raw[33:]),
	}
}

// Thumbprint は公開鍵の JWK Thumbprint（RFC 7638）。認可の要求の dpop_jkt と、トークンの cnf.jkt になる。
func (k *DPoPKey) Thumbprint() string {
	j := k.jwk()
	// 必須の項目だけを、名前の順に、空白なしで並べる
	sum := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + j["x"] + `","y":"` + j["y"] + `"}`))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Proof は DPoP の証明（DPoP ヘッダーの値）を作る。target は要求の URL（クエリと断片は除く）、
// accessToken はリソースへの要求なら付けるトークン（token エンドポイントへは空）、nonce はサーバーが
// DPoP-Nonce で求めた値（無ければ空）。
func (k *DPoPKey) Proof(method, target, accessToken, nonce string, now time.Time) (string, error) {
	u, err := url.Parse(target)
	if err != nil {
		return "", err
	}
	u.RawQuery, u.Fragment, u.RawFragment = "", "", ""
	jti := make([]byte, 16)
	_, _ = rand.Read(jti)
	claims := map[string]any{
		"jti": base64.RawURLEncoding.EncodeToString(jti),
		"htm": method,
		"htu": u.String(),
		"iat": now.Unix(),
	}
	if accessToken != "" {
		claims["ath"] = sha256b64(accessToken)
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	return k.sign(map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": k.jwk()}, claims)
}

func (k *DPoPKey) sign(header, claims map[string]any) (string, error) {
	h, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	c, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signed := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	sum := sha256.Sum256([]byte(signed))
	r, s, err := ecdsa.Sign(rand.Reader, k.key, sum[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signed + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}
