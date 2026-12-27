package bff

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLoginFlow(t *testing.T) {
	o := newOP(t)
	c := o.client()
	c.Resource = "https://api.example"
	c.Scopes = []string{"email"}
	authURL, ar, err := c.AuthURL(ctx(), AuthOptions{MaxAge: 900, ACRValues: []string{"aal2"}, Extra: map[string][]string{"org": {"org_1"}, "state": {"evil"}}})
	if err != nil {
		t.Fatal(err)
	}
	code, q := o.authorize(t, authURL)
	for k, want := range map[string]string{"response_type": "code", "client_id": "app", "scope": "openid email", "code_challenge_method": "S256",
		"resource": "https://api.example", "max_age": "900", "acr_values": "aal2", "org": "org_1", "state": ar.State, "nonce": ar.Nonce,
		"redirect_uri": "https://app.example/auth/callback"} {
		if q.Get(k) != want {
			t.Errorf("%s = %q, want %q", k, q.Get(k), want)
		}
	}
	if q.Get("dpop_jkt") != "" {
		t.Error("DPoP を使わないのに dpop_jkt を付けた")
	}
	tok, id, err := c.Exchange(ctx(), ar, code)
	if err != nil {
		t.Fatal(err)
	}
	if tok.AccessToken != "at1" || tok.RefreshToken != "rt1" || id.Subject != "usr_1" || id.SID != "ses_1" {
		t.Errorf("%+v %+v", tok, id)
	}
	if o.lastToken.Get("resource") != "https://api.example" || o.lastToken.Get("code_verifier") != ar.Verifier {
		t.Errorf("token の要求：%v", o.lastToken)
	}
	// 同じ code は 2 度使えない
	if _, _, err := c.Exchange(ctx(), ar, code); err == nil {
		t.Error("同じ code で 2 度交換できた")
	}

	// 更新：新しいリフレッシュトークンが来なければ前のものを残す
	t2, err := c.Refresh(ctx(), tok, id.Subject, nil)
	if err != nil || t2.AccessToken != "at2" || t2.RefreshToken != "rt1" || t2.IDToken != tok.IDToken {
		t.Errorf("refresh：%+v %v", t2, err)
	}
	// 更新の ID トークンの主体が違えば受けない
	o.refreshOut = map[string]any{"id_token": o.idToken(map[string]any{"sub": "usr_2"})}
	if _, err := c.Refresh(ctx(), tok, id.Subject, nil); err == nil {
		t.Error("主体の変わった更新を受けた")
	}

	if err := c.Revoke(ctx(), "rt1", "refresh_token"); err != nil || len(o.revoked) != 1 || o.revoked[0] != "rt1" {
		t.Errorf("revoke：%v %v", err, o.revoked)
	}
}

func TestIDTokenChecks(t *testing.T) {
	now := time.Now().Unix()
	for name, extra := range map[string]map[string]any{
		"iss が違う":            {"iss": "https://evil.example"},
		"aud が違う":            {"aud": "other"},
		"aud が複数で azp が無い":   {"aud": []string{"app", "other"}},
		"azp が違う":            {"azp": "other"},
		"期限切れ":               {"exp": now - 120},
		"未来の iat":            {"iat": now + 600},
		"exp が無い":            {"exp": nil},
		"sub が無い":            {"sub": nil},
		"nonce が違う":          {"nonce": "x"},
		"max_age より古い認証":     {"auth_time": now - 2000},
		"max_age なのに認証時刻が無い": {"auth_time": nil},
	} {
		o := newOP(t)
		o.idClaims = func(url.Values) map[string]any { return extra }
		c := o.client()
		authURL, ar, err := c.AuthURL(ctx(), AuthOptions{MaxAge: 900})
		if err != nil {
			t.Fatal(err)
		}
		code, _ := o.authorize(t, authURL)
		if _, _, err := c.Exchange(ctx(), ar, code); err == nil {
			t.Errorf("%s：受け付けた", name)
		}
	}
	// aud が複数でも azp がクライアントならよい
	o := newOP(t)
	o.idClaims = func(url.Values) map[string]any {
		return map[string]any{"aud": []string{"app", "other"}, "azp": "app"}
	}
	c := o.client()
	authURL, ar, _ := c.AuthURL(ctx(), AuthOptions{})
	code, _ := o.authorize(t, authURL)
	if _, _, err := c.Exchange(ctx(), ar, code); err != nil {
		t.Errorf("azp がクライアント：%v", err)
	}
}

func TestSignatureChecks(t *testing.T) {
	o := newOP(t)
	c := o.client()
	if _, err := c.Discover(ctx()); err != nil {
		t.Fatal(err)
	}
	good := o.idToken(map[string]any{"nonce": "n"})
	if _, err := c.VerifyIDToken(ctx(), good, "n", 0); err != nil {
		t.Fatalf("正しいトークン：%v", err)
	}
	parts := strings.Split(good, ".")
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	for name, tok := range map[string]string{
		"alg が none":   enc(map[string]string{"alg": "none"}) + "." + parts[1] + ".",
		"alg が HS256":  enc(map[string]string{"alg": "HS256", "kid": "k1"}) + "." + parts[1] + "." + parts[2],
		"中身を書き換えた":     parts[0] + "." + enc(map[string]any{"iss": o.issuer(), "sub": "admin", "aud": "app", "exp": 9e9, "iat": 1, "nonce": "n"}) + "." + parts[2],
		"知らない kid":     o.sign(map[string]any{"kid": "k9"}, map[string]any{"iss": o.issuer(), "sub": "u", "aud": "app", "exp": 9e9, "iat": 1, "nonce": "n"}),
		"crit がある":     o.sign(map[string]any{"crit": []string{"x"}}, map[string]any{"iss": o.issuer(), "sub": "u", "aud": "app", "exp": 9e9, "iat": 1, "nonce": "n"}),
		"区切りが足りない":     parts[0] + "." + parts[1],
		"許していない方式（RS）": enc(map[string]string{"alg": "RS256", "kid": "k1"}) + "." + parts[1] + "." + parts[2],
	} {
		if _, err := c.VerifyIDToken(ctx(), tok, "n", 0); err == nil {
			t.Errorf("%s：受け付けた", name)
		}
	}

	// 鍵の入れ替え：知らない kid は読み直す。ただし間隔を空ける
	c.keys.fetched = time.Now().Add(-time.Hour)
	old := o.key
	o.mu.Lock()
	o.key, o.kid = mustKey(t), "k2"
	o.mu.Unlock()
	if _, err := c.VerifyIDToken(ctx(), o.idToken(map[string]any{"nonce": "n"}), "n", 0); err != nil {
		t.Errorf("入れ替えた鍵：%v", err)
	}
	_ = old
}

func mustKey(t *testing.T) *ecdsa.PrivateKey {
	k, err := NewDPoPKey()
	if err != nil {
		t.Fatal(err)
	}
	return k.key
}

func TestDPoP(t *testing.T) {
	o := newOP(t)
	o.dpopNonce = "n-1"
	c := o.client()
	c.DPoP = true
	authURL, ar, err := c.AuthURL(ctx(), AuthOptions{})
	if err != nil {
		t.Fatal(err)
	}
	code, q := o.authorize(t, authURL)
	key := &DPoPKey{}
	if err := key.UnmarshalBinary(ar.DPoPKey); err != nil {
		t.Fatal(err)
	}
	if q.Get("dpop_jkt") != key.Thumbprint() {
		t.Errorf("dpop_jkt = %q, want %q", q.Get("dpop_jkt"), key.Thumbprint())
	}
	tok, _, err := c.Exchange(ctx(), ar, code) // 1 度目は use_dpop_nonce で断られ、やり直す
	if err != nil {
		t.Fatal(err)
	}
	if tok.TokenType != "DPoP" {
		t.Errorf("token_type = %q", tok.TokenType)
	}
	checkProof(t, o.lastDPoP, key, "POST", o.issuer()+"/token", "", "n-1")

	// 鍵があるのに Bearer で出たトークンは受けない
	o.tokenType = "Bearer"
	if _, err := c.Refresh(ctx(), tok, "usr_1", ar.DPoPKey); err == nil {
		t.Error("DPoP を求めたのに Bearer のトークンを受けた")
	}
	o.tokenType = ""

	// リソースへの要求
	req, _ := newRequest("GET", "https://api.example/v1/things?x=1")
	if err := c.AuthorizeRequest(req, tok, ar.DPoPKey); err != nil {
		t.Fatal(err)
	}
	if req.Header.Get("Authorization") != "DPoP at1" {
		t.Errorf("Authorization = %q", req.Header.Get("Authorization"))
	}
	checkProof(t, req.Header.Get("DPoP"), key, "GET", "https://api.example/v1/things", "at1", "")

	// 鍵は保存して読み戻せる
	b, _ := key.MarshalBinary()
	k2 := &DPoPKey{}
	if err := k2.UnmarshalBinary(b); err != nil || k2.Thumbprint() != key.Thumbprint() {
		t.Errorf("読み戻した鍵：%v", err)
	}
}

// RFC 7638 の例（RSA）は使えないので、P-256 の Thumbprint を、仕様どおりの JSON から作り直して比べる。
func TestThumbprintFormat(t *testing.T) {
	k, _ := NewDPoPKey()
	j := k.jwk()
	b, _ := json.Marshal(map[string]string{"crv": j["crv"], "kty": j["kty"], "x": j["x"], "y": j["y"]}) // encoding/json は名前の順
	sum := sha256.Sum256(b)
	if k.Thumbprint() != base64.RawURLEncoding.EncodeToString(sum[:]) {
		t.Error("Thumbprint が RFC 7638 の形と違う")
	}
}

// checkProof は DPoP の証明を確かめる（リソースサーバーがするのと同じ）。
func checkProof(t *testing.T, proof string, key *DPoPKey, method, htu, at, nonce string) {
	t.Helper()
	h, payload, signed, sig, err := parseJWS(proof)
	if err != nil {
		t.Fatal(err)
	}
	if h.Typ != "dpop+jwt" || h.Alg != "ES256" {
		t.Errorf("header %+v", h)
	}
	var j jwk
	_ = json.Unmarshal(h.JWK, &j)
	pub, err := j.public()
	if err != nil {
		t.Fatal(err)
	}
	if err := verifySig("ES256", pub, signed, sig); err != nil {
		t.Errorf("証明の署名：%v", err)
	}
	if pk := pub.(*ecdsa.PublicKey); !pk.Equal(&key.key.PublicKey) {
		t.Error("証明の鍵が違う")
	}
	var cl map[string]any
	_ = json.Unmarshal(payload, &cl)
	wantATH := ""
	if at != "" {
		wantATH = sha256b64(at)
	}
	if cl["htm"] != method || cl["htu"] != htu || str(cl["ath"]) != wantATH || str(cl["nonce"]) != nonce || str(cl["jti"]) == "" {
		t.Errorf("証明の中身：%v", cl)
	}
}

func str(v any) string { s, _ := v.(string); return s }

func TestPAR(t *testing.T) {
	o := newOP(t)
	o.par = true
	c := o.client()
	authURL, ar, err := c.AuthURL(ctx(), AuthOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(authURL, "request_uri=") || strings.Contains(authURL, "code_challenge") {
		t.Errorf("PAR を使っていない：%s", authURL)
	}
	code, _ := o.authorize(t, authURL)
	if _, _, err := c.Exchange(ctx(), ar, code); err != nil {
		t.Error(err)
	}
}

func TestLogoutToken(t *testing.T) {
	o := newOP(t)
	c := o.client()
	now := time.Now().Unix()
	ev := map[string]any{logoutEvent: map[string]any{}}
	base := func(extra map[string]any) map[string]any {
		m := map[string]any{"iss": o.issuer(), "aud": "app", "iat": now, "jti": "j1", "sid": "ses_1", "events": ev}
		for k, v := range extra {
			if v == nil {
				delete(m, k)
			} else {
				m[k] = v
			}
		}
		return m
	}
	lt, err := c.VerifyLogoutToken(ctx(), o.sign(map[string]any{"typ": "logout+jwt"}, base(nil)))
	if err != nil || lt.SID != "ses_1" || lt.JTI != "j1" {
		t.Fatalf("%+v %v", lt, err)
	}
	for name, tok := range map[string]string{
		"events が無い":    o.sign(nil, base(map[string]any{"events": nil})),
		"nonce がある":     o.sign(nil, base(map[string]any{"nonce": "x"})),
		"sub も sid も無い": o.sign(nil, base(map[string]any{"sid": nil})),
		"jti が無い":       o.sign(nil, base(map[string]any{"jti": nil})),
		"aud が違う":       o.sign(nil, base(map[string]any{"aud": "other"})),
		"古い":            o.sign(nil, base(map[string]any{"iat": now - 3600})),
		"typ が違う":       o.sign(map[string]any{"typ": "JWT"}, base(nil)),
		"ID トークン":       o.idToken(map[string]any{"nonce": "n"}),
	} {
		if _, err := c.VerifyLogoutToken(ctx(), tok); err == nil {
			t.Errorf("%s：受け付けた", name)
		}
	}
}

func TestDiscoveryChecks(t *testing.T) {
	o := newOP(t)
	c := o.client()
	c.Issuer += "/other"
	if _, err := c.Discover(ctx()); err == nil {
		t.Error("issuer が違うのに使った")
	}
	// 失敗は覚えず、次に呼んだときに読み直す
	c.Issuer = o.issuer()
	if _, _, err := c.AuthURL(ctx(), AuthOptions{}); err != nil {
		t.Errorf("失敗を覚えて、読み直さなかった：%v", err)
	}
	var oe *OAuthError
	o2 := newOP(t)
	c2 := o2.client()
	c2.ClientSecret = "wrong"
	authURL, ar, _ := c2.AuthURL(ctx(), AuthOptions{})
	code, _ := o2.authorize(t, authURL)
	if _, _, err := c2.Exchange(ctx(), ar, code); !errors.As(err, &oe) || oe.Code != "invalid_client" {
		t.Errorf("OAuth のエラー：%v", err)
	}
}

func TestJWKChecks(t *testing.T) {
	for name, k := range map[string]jwk{
		"短い RSA":     {Kty: "RSA", N: base64.RawURLEncoding.EncodeToString(big.NewInt(12345).Bytes()), E: "AQAB"},
		"曲線の外の点":     {Kty: "EC", Crv: "P-256", X: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), Y: base64.RawURLEncoding.EncodeToString(make([]byte, 32))},
		"知らない曲線":     {Kty: "EC", Crv: "secp256k1"},
		"短い Ed25519": {Kty: "OKP", Crv: "Ed25519", X: "AAAA"},
		"知らない種類":     {Kty: "oct"},
	} {
		if _, err := k.public(); err == nil {
			t.Errorf("%s：読めた", name)
		}
	}
	_ = elliptic.P256
}

func TestDiscoveryRetry(t *testing.T) {
	o := newOP(t)
	var down atomic.Bool
	down.Store(true)
	front := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		o.serve(w, r)
	}))
	t.Cleanup(front.Close)
	o.srv = front // ディスカバリーの答えも front を指す
	c := o.client()
	if _, err := c.Discover(ctx()); err == nil {
		t.Fatal("落ちているのに読めた")
	}
	down.Store(false)
	if _, err := c.Discover(ctx()); err != nil {
		t.Fatalf("戻ったのに読み直さない：%v", err)
	}
}

func TestDiscoveryHTTP(t *testing.T) {
	serve := func(endpoints func(self string) map[string]any) *httptest.Server {
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			m := endpoints(srv.URL)
			m["issuer"] = srv.URL
			_ = json.NewEncoder(w).Encode(m)
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	// 開発用の localhost なら http でもよい
	local := serve(func(self string) map[string]any {
		return map[string]any{"authorization_endpoint": self + "/authorize", "token_endpoint": self + "/token", "jwks_uri": self + "/jwks"}
	})
	c := &Client{Issuer: local.URL, ClientID: "app", RedirectURL: "http://localhost:8080/cb"}
	if _, err := c.Discover(ctx()); err != nil {
		t.Errorf("localhost の http を断った：%v", err)
	}
	// 本番のホスト名の http は断る
	for name, ep := range map[string]string{
		"authorization_endpoint": "http://iam.example.com/authorize",
		"token_endpoint":         "http://iam.example.com/token",
		"jwks_uri":               "http://iam.example.com/jwks",
		"revocation_endpoint":    "http://iam.example.com/revoke",
		"localhost に見せかけた名前":     "http://localhost.evil.example/token",
	} {
		srv := serve(func(self string) map[string]any {
			m := map[string]any{"authorization_endpoint": self + "/authorize", "token_endpoint": self + "/token", "jwks_uri": self + "/jwks"}
			key := name
			if _, ok := m[key]; !ok && key != "revocation_endpoint" {
				key = "token_endpoint"
			}
			m[key] = ep
			return m
		})
		c := &Client{Issuer: srv.URL, ClientID: "app", RedirectURL: "http://localhost:8080/cb"}
		if _, err := c.Discover(ctx()); err == nil {
			t.Errorf("%s：%s を受けた", name, ep)
		}
	}
	for host, want := range map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true, "iam.example.com": false, "localhost.evil.example": false, "10.0.0.1": false} {
		if got := loopback(host); got != want {
			t.Errorf("loopback(%q) = %v", host, got)
		}
	}
}
