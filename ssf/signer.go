// Package ssf は OpenID Shared Signals Framework（SSF 1.0）の部品。Security Event Token（SET、RFC 8417）の署名と、
// push（RFC 8935）での送り・受け、CAEP の risk-level-change、受け手のストリームへの対象の追加（subjects:add）を持つ。
//
// 使い方の変化の検知（usage/baseline）を IAM のリスクの点数に入れ、IAM で本人が答えた結果（「自分だ」「自分ではない」）を
// 検知に戻す流れ（mdm の ADR 0020・0021）を、どのサービスでも同じに組めるようにする。
package ssf

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
)

// Signer は SET に署名する鍵（ES256）。
type Signer struct {
	Key *ecdsa.PrivateKey
	KID string
}

// NewSigner は鍵から Signer を作る。kid は公開鍵の JWK のサムプリント（RFC 7638）。
func NewSigner(key *ecdsa.PrivateKey) (*Signer, error) {
	if key.Curve != elliptic.P256() {
		return nil, errors.New("ssf: 署名の鍵は P-256 にする")
	}
	jwk := publicJWK(&key.PublicKey, "")
	b, _ := json.Marshal(map[string]string{"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]})
	sum := sha256.Sum256(b)
	return &Signer{Key: key, KID: base64.RawURLEncoding.EncodeToString(sum[:])}, nil
}

// LoadOrCreateSigner は PEM の鍵を読む。無ければ作って保存する（0600）。
func LoadOrCreateSigner(path string) (*Signer, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			return nil, err
		}
		return NewSigner(key)
	}
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("ssf: %s は PEM ではない", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		ek, err2 := x509.ParseECPrivateKey(blk.Bytes)
		if err2 != nil {
			return nil, err
		}
		k = ek
	}
	key, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("ssf: 署名の鍵は ECDSA（P-256）にする")
	}
	return NewSigner(key)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func pad32(n *big.Int) []byte {
	out := make([]byte, 32)
	n.FillBytes(out)
	return out
}

func publicJWK(pub *ecdsa.PublicKey, kid string) map[string]string {
	ecdh, _ := pub.ECDH()
	raw := ecdh.Bytes() // 0x04 || X || Y
	j := map[string]string{"kty": "EC", "crv": "P-256", "x": b64(raw[1:33]), "y": b64(raw[33:65])}
	if kid != "" {
		j["kid"], j["use"], j["alg"] = kid, "sig", "ES256"
	}
	return j
}

// JWKS は公開鍵の JWK Set（受け手が SET を確かめるのに使う）。
func (s *Signer) JWKS() []byte {
	b, _ := json.Marshal(map[string]any{"keys": []any{publicJWK(&s.Key.PublicKey, s.KID)}})
	return b
}

// Sign は claims を JWS（ES256、typ secevent+jwt）にする。
func (s *Signer) Sign(claims map[string]any) (string, error) {
	h, _ := json.Marshal(map[string]string{"alg": "ES256", "typ": "secevent+jwt", "kid": s.KID})
	c, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := b64(h) + "." + b64(c)
	sum := sha256.Sum256([]byte(input))
	r, ss, err := ecdsa.Sign(rand.Reader, s.Key, sum[:])
	if err != nil {
		return "", err
	}
	return input + "." + b64(append(pad32(r), pad32(ss)...)), nil
}

// Public は署名を確かめる公開鍵（テスト用）。
func (s *Signer) Public() crypto.PublicKey { return &s.Key.PublicKey }
