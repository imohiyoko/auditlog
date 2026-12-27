package bff

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	_ "crypto/sha512" // crypto.SHA384・SHA512 を使えるようにする
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// 受け付ける署名の方式。共通鍵（HS256 など）と none は受けない（公開鍵の取り違えや、署名の無いトークンを通さない）。
var algs = []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}

// jwk は JSON Web Key（RFC 7517）のうち、署名の確かめに要るもの。
type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func b64(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

// public は JWK から公開鍵を作る。
func (k jwk) public() (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		n, err1 := b64(k.N)
		e, err2 := b64(k.E)
		if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 {
			return nil, errors.New("bad RSA key")
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if pub.N.BitLen() < 2048 {
			return nil, errors.New("RSA key is shorter than 2048 bits")
		}
		return pub, nil
	case "EC":
		var c elliptic.Curve
		switch k.Crv {
		case "P-256":
			c = elliptic.P256()
		case "P-384":
			c = elliptic.P384()
		case "P-521":
			c = elliptic.P521()
		default:
			return nil, fmt.Errorf("unsupported curve %q", k.Crv)
		}
		x, err1 := b64(k.X)
		y, err2 := b64(k.Y)
		size := (c.Params().BitSize + 7) / 8
		if err1 != nil || err2 != nil || len(x) != size || len(y) != size {
			return nil, errors.New("bad EC key")
		}
		// 曲線の上の点でなければ読めない
		raw := append(append([]byte{4}, x...), y...)
		pub, err := ecdsa.ParseUncompressedPublicKey(c, raw)
		if err != nil {
			return nil, errors.New("EC point is not on the curve")
		}
		return pub, nil
	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, fmt.Errorf("unsupported curve %q", k.Crv)
		}
		x, err := b64(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return nil, errors.New("bad Ed25519 key")
		}
		return ed25519.PublicKey(x), nil
	}
	return nil, fmt.Errorf("unsupported key type %q", k.Kty)
}

// verifySig は alg の方式で、key による sig を確かめる。
func verifySig(alg string, key crypto.PublicKey, signed, sig []byte) error {
	hash := func(h crypto.Hash) []byte {
		w := h.New()
		w.Write(signed)
		return w.Sum(nil)
	}
	bad := errors.New("signature does not match")
	switch alg {
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512":
		pub, ok := key.(*rsa.PublicKey)
		if !ok {
			return errors.New("key is not RSA")
		}
		h := map[byte]crypto.Hash{'2': crypto.SHA256, '3': crypto.SHA384, '5': crypto.SHA512}[alg[2]]
		var err error
		if alg[0] == 'R' {
			err = rsa.VerifyPKCS1v15(pub, h, hash(h), sig)
		} else {
			err = rsa.VerifyPSS(pub, h, hash(h), sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		}
		if err != nil {
			return bad
		}
		return nil
	case "ES256", "ES384", "ES512":
		pub, ok := key.(*ecdsa.PublicKey)
		want := map[string]elliptic.Curve{"ES256": elliptic.P256(), "ES384": elliptic.P384(), "ES512": elliptic.P521()}[alg]
		if !ok || pub.Curve != want {
			return errors.New("key does not match the algorithm")
		}
		h := map[string]crypto.Hash{"ES256": crypto.SHA256, "ES384": crypto.SHA384, "ES512": crypto.SHA512}[alg]
		size := (want.Params().BitSize + 7) / 8
		if len(sig) != 2*size {
			return bad
		}
		r, s := new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:])
		if !ecdsa.Verify(pub, hash(h), r, s) {
			return bad
		}
		return nil
	case "EdDSA":
		pub, ok := key.(ed25519.PublicKey)
		if !ok {
			return errors.New("key is not Ed25519")
		}
		if !ed25519.Verify(pub, signed, sig) {
			return bad
		}
		return nil
	}
	return fmt.Errorf("unsupported algorithm %q", alg)
}

// header は JWS の保護されたヘッダー。
type header struct {
	Alg  string          `json:"alg"`
	Kid  string          `json:"kid"`
	Typ  string          `json:"typ"`
	Crit []string        `json:"crit"`
	JWK  json.RawMessage `json:"jwk"`
}

// parseJWS は JWS のコンパクトな形を分け、ヘッダーと中身を読む（署名はまだ確かめない）。
func parseJWS(token string) (h header, payload []byte, signed, sig []byte, err error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return h, nil, nil, nil, errors.New("not a JWS compact serialization")
	}
	hb, err1 := b64(parts[0])
	payload, err2 := b64(parts[1])
	sig, err3 := b64(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return h, nil, nil, nil, errors.New("bad base64url")
	}
	if err := json.Unmarshal(hb, &h); err != nil {
		return h, nil, nil, nil, errors.New("bad JWS header")
	}
	if len(h.Crit) > 0 {
		return h, nil, nil, nil, errors.New("unsupported critical header")
	}
	return h, payload, []byte(parts[0] + "." + parts[1]), sig, nil
}

// keySet は認可サーバーの公開鍵（jwks_uri）。知らない kid が来たら読み直す（鍵の入れ替えに付いていく）。
type keySet struct {
	url  string
	http func() *http.Client

	mu      sync.Mutex
	keys    []jwk
	fetched time.Time
}

// 読み直しの間隔の下限（知らない kid のトークンで、認可サーバーを叩かせない）。
const jwksMinInterval = 30 * time.Second

func (s *keySet) fetch(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.http().Do(req)
	if err != nil {
		return fmt.Errorf("jwks: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks: HTTP %d", resp.StatusCode)
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return fmt.Errorf("jwks: %w", err)
	}
	s.keys, s.fetched = set.Keys, time.Now()
	return nil
}

// find は、kid と alg に合う署名用の鍵を返す。
func (s *keySet) find(ctx context.Context, kid, alg string) (crypto.PublicKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pick := func() (crypto.PublicKey, error) {
		var found []jwk
		for _, k := range s.keys {
			if (kid == "" || k.Kid == kid) && (k.Use == "" || k.Use == "sig") && (k.Alg == "" || k.Alg == alg) {
				found = append(found, k)
			}
		}
		if len(found) != 1 {
			return nil, nil // 無いか、kid が無くて 1 つに決まらない
		}
		return found[0].public()
	}
	if s.keys != nil {
		if k, err := pick(); k != nil || err != nil {
			return k, err
		}
		if time.Since(s.fetched) < jwksMinInterval {
			return nil, errors.New("no matching key")
		}
	}
	if err := s.fetch(ctx); err != nil {
		return nil, err
	}
	k, err := pick()
	if k == nil && err == nil {
		return nil, errors.New("no matching key")
	}
	return k, err
}

// verifyJWT は署名を確かめ、中身の JSON を返す。typ を指定すれば、ヘッダーの typ と比べる（大文字・小文字と
// "application/" の有無は問わない。RFC 7515 4.1.9）。
func verifyJWT(ctx context.Context, ks *keySet, token string, allowed []string, typ string) ([]byte, error) {
	h, payload, signed, sig, err := parseJWS(token)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(algs, h.Alg) || (len(allowed) > 0 && !slices.Contains(allowed, h.Alg)) {
		return nil, fmt.Errorf("algorithm %q is not allowed", h.Alg)
	}
	if typ != "" && !strings.EqualFold(strings.TrimPrefix(strings.ToLower(h.Typ), "application/"), typ) {
		return nil, fmt.Errorf("typ %q is not %q", h.Typ, typ)
	}
	key, err := ks.find(ctx, h.Kid, h.Alg)
	if err != nil {
		return nil, err
	}
	if err := verifySig(h.Alg, key, signed, sig); err != nil {
		return nil, err
	}
	return payload, nil
}

// audience は aud（文字列か配列）。
type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	if bytes.Equal(b, []byte("null")) {
		*a = nil
		return nil
	}
	var one string
	if json.Unmarshal(b, &one) == nil {
		*a = audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return errors.New("aud is neither a string nor an array of strings")
	}
	*a = many
	return nil
}

// sha256b64 は base64url(SHA-256(s))。PKCE の code_challenge と DPoP の ath に使う。
func sha256b64(s string) string {
	sum := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
