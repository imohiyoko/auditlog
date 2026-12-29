package bff

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// op はテスト用の OpenID Provider。
type op struct {
	t   *testing.T
	srv *httptest.Server
	key *ecdsa.PrivateKey
	kid string

	mu         sync.Mutex
	par        bool
	dpopNonce  string // 空でなければ、token エンドポイントは DPoP-Nonce を求める
	codes      map[string]url.Values
	lastToken  url.Values
	lastDPoP   string
	revoked    []string
	idClaims   func(code url.Values) map[string]any
	tokenType  string
	refreshOut map[string]any
	onRefresh  func() // 取り直しの途中で呼ぶ
}

func newOP(t *testing.T) *op {
	o := &op{t: t, kid: "k1", codes: map[string]url.Values{}}
	o.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	o.srv = httptest.NewTLSServer(http.HandlerFunc(o.serve))
	t.Cleanup(o.srv.Close)
	return o
}

func (o *op) issuer() string { return o.srv.URL }

func (o *op) client() *Client {
	return &Client{Issuer: o.issuer(), ClientID: "app", ClientSecret: "s&c", RedirectURL: "https://app.example/auth/callback",
		HTTP: o.srv.Client()}
}

func (o *op) jwk() map[string]string {
	raw, _ := o.key.PublicKey.Bytes()
	return map[string]string{"kty": "EC", "crv": "P-256", "kid": o.kid, "alg": "ES256", "use": "sig",
		"x": base64.RawURLEncoding.EncodeToString(raw[1:33]), "y": base64.RawURLEncoding.EncodeToString(raw[33:])}
}

// sign は ES256 で JWT を作る。
func (o *op) sign(header, claims map[string]any) string {
	if header == nil {
		header = map[string]any{}
	}
	if _, ok := header["alg"]; !ok {
		header["alg"] = "ES256"
	}
	if _, ok := header["kid"]; !ok {
		header["kid"] = o.kid
	}
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	signed := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	sum := sha256.Sum256([]byte(signed))
	r, s, _ := ecdsa.Sign(rand.Reader, o.key, sum[:])
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signed + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (o *op) idToken(extra map[string]any) string {
	now := time.Now().Unix()
	c := map[string]any{"iss": o.issuer(), "sub": "usr_1", "aud": "app", "exp": now + 300, "iat": now, "auth_time": now, "sid": "ses_1"}
	for k, v := range extra {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	return o.sign(nil, c)
}

func (o *op) serve(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	js := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	auth := func() bool {
		id, secret, ok := r.BasicAuth()
		return ok && id == "app" && secret == "s%26c"
	}
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		m := map[string]any{"issuer": o.issuer(), "authorization_endpoint": o.issuer() + "/authorize", "token_endpoint": o.issuer() + "/token",
			"jwks_uri": o.issuer() + "/jwks", "revocation_endpoint": o.issuer() + "/revoke", "id_token_signing_alg_values_supported": []string{"ES256"}}
		if o.par {
			m["pushed_authorization_request_endpoint"] = o.issuer() + "/par"
			m["require_pushed_authorization_requests"] = true
		}
		js(200, m)
	case "/jwks":
		js(200, map[string]any{"keys": []any{o.jwk()}})
	case "/par":
		if !auth() {
			js(401, map[string]string{"error": "invalid_client"})
			return
		}
		_ = r.ParseForm()
		o.codes["par:"+r.PostForm.Get("state")] = r.PostForm
		js(201, map[string]any{"request_uri": "urn:par:" + r.PostForm.Get("state"), "expires_in": 60})
	case "/token":
		if !auth() {
			js(401, map[string]string{"error": "invalid_client"})
			return
		}
		_ = r.ParseForm()
		o.lastToken, o.lastDPoP = r.PostForm, r.Header.Get("DPoP")
		if o.dpopNonce != "" {
			if p := o.lastDPoP; p == "" || claim(p, "nonce") != o.dpopNonce {
				w.Header().Set("DPoP-Nonce", o.dpopNonce)
				js(400, map[string]string{"error": "use_dpop_nonce"})
				return
			}
		}
		tt := "Bearer"
		if o.lastDPoP != "" {
			tt = "DPoP"
		}
		if o.tokenType != "" {
			tt = o.tokenType
		}
		switch r.PostForm.Get("grant_type") {
		case "authorization_code":
			q, ok := o.codes[r.PostForm.Get("code")]
			if !ok || sha256b64(r.PostForm.Get("code_verifier")) != q.Get("code_challenge") {
				js(400, map[string]string{"error": "invalid_grant"})
				return
			}
			delete(o.codes, r.PostForm.Get("code"))
			extra := map[string]any{"nonce": q.Get("nonce")}
			if o.idClaims != nil {
				for k, v := range o.idClaims(q) {
					extra[k] = v
				}
			}
			js(200, map[string]any{"access_token": "at1", "token_type": tt, "expires_in": 300, "refresh_token": "rt1", "id_token": o.idToken(extra)})
		case "refresh_token":
			if r.PostForm.Get("refresh_token") != "rt1" {
				js(400, map[string]string{"error": "invalid_grant"})
				return
			}
			out := map[string]any{"access_token": "at2", "token_type": tt, "expires_in": 300}
			if o.onRefresh != nil {
				o.onRefresh()
			}
			for k, v := range o.refreshOut {
				out[k] = v
			}
			js(200, out)
		}
	case "/revoke":
		_ = r.ParseForm()
		o.revoked = append(o.revoked, r.PostForm.Get("token"))
		w.WriteHeader(200)
	default:
		http.NotFound(w, r)
	}
}

// authorize は、ブラウザがログインして戻り先へ code を持って戻るところを真似る。
func (o *op) authorize(t *testing.T, authURL string) (code string, q url.Values) {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	q = u.Query()
	o.mu.Lock()
	defer o.mu.Unlock()
	if uri := q.Get("request_uri"); uri != "" {
		q = o.codes["par:"+strings.TrimPrefix(uri, "urn:par:")]
	}
	code = "code-" + q.Get("state")[:8]
	o.codes[code] = q
	return code, q
}

// claim は JWT の中身の項目を、署名を確かめずに読む（テスト用）。
func claim(jwt, name string) string {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return ""
	}
	b, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if s, ok := m[name].(string); ok {
		return s
	}
	return ""
}

func ctx() context.Context { return context.Background() }

func newRequest(method, target string) (*http.Request, error) {
	return http.NewRequest(method, target, nil)
}
