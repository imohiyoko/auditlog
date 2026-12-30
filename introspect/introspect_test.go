package introspect

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

type specCase struct {
	Name   string `json:"name"`
	Config struct {
		Issuer   string `json:"issuer"`
		Audience string `json:"audience"`
	} `json:"config"`
	Response json.RawMessage `json:"response"`
	Now      int64           `json:"now"`
	Proof    struct {
		DPoPJKT        string `json:"dpop_jkt"`
		CertThumbprint string `json:"cert_thumbprint"`
	} `json:"proof"`
	Want string `json:"want"`
}

// server は、決まった応答を返すイントロスペクションのエンドポイント。呼ばれた数を数え、認証と形を確かめる。
func server(t *testing.T, body func() []byte, calls *atomic.Int32) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		id, secret, ok := r.BasicAuth()
		if !ok || id != "rs%3A1" || secret != "s%26cret" {
			http.Error(w, "bad client", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.PostFormValue("token") == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body())
	}))
	t.Cleanup(s.Close)
	return s
}

// 言語によらない仕様のテスト例（spec/introspect/responses.json）を通す。
func TestSpec(t *testing.T) {
	b, err := os.ReadFile("../spec/introspect/responses.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []specCase
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	for _, sc := range cases {
		var calls atomic.Int32
		s := server(t, func() []byte { return sc.Response }, &calls)
		c := &Client{Endpoint: s.URL, ClientID: "rs:1", ClientSecret: "s&cret", Issuer: sc.Config.Issuer, Audience: sc.Config.Audience,
			Now: func() time.Time { return time.Unix(sc.Now, 0) }}
		_, err := c.Check(context.Background(), "tok", Proof{DPoPJKT: sc.Proof.DPoPJKT, CertThumbprint: sc.Proof.CertThumbprint})
		got := "ok"
		switch {
		case errors.Is(err, ErrInactive):
			got = "inactive"
		case err != nil:
			got = "error"
		}
		if got != sc.Want {
			t.Errorf("%s: got %s (%v), want %s", sc.Name, got, err, sc.Want)
		}
	}
}

func TestFields(t *testing.T) {
	var calls atomic.Int32
	s := server(t, func() []byte {
		return []byte(`{"active":true,"sub":"usr_1","client_id":"cli_1","scope":"a b","exp":4102444800,"principal_type":"user",
			"org_id":"org_1","sid":"ses_1","auth_time":1767225600,"amr":["pwd","otp"],"acr":"aal2","act":{"sub":"svc_1"},"aud":"x"}`)
	}, &calls)
	c := &Client{Endpoint: s.URL, ClientID: "rs:1", ClientSecret: "s&cret"}
	tok, err := c.Check(context.Background(), "tok", Proof{})
	if err != nil {
		t.Fatal(err)
	}
	if tok.Principal() != "usr_1" || tok.OrgID != "org_1" || tok.SID != "ses_1" || tok.PrincipalType != "user" || tok.ACR != "aal2" ||
		!tok.HasScope("b") || tok.HasScope("c") || len(tok.AMR) != 2 || string(tok.Act) != `{"sub":"svc_1"}` ||
		tok.AuthTime.Unix() != 1767225600 || tok.Expiry.Unix() != 4102444800 || len(tok.Audience) != 1 {
		t.Errorf("%+v", tok)
	}
}

func TestCache(t *testing.T) {
	var calls atomic.Int32
	active := []byte(`{"active":true,"sub":"usr_1","exp":1767225610}`)
	s := server(t, func() []byte { return active }, &calls)
	now := time.Unix(1767225600, 0)
	c := &Client{Endpoint: s.URL, ClientID: "rs:1", ClientSecret: "s&cret", CacheTTL: 30 * time.Second, Now: func() time.Time { return now }}
	ctx := context.Background()
	for range 3 {
		if _, err := c.Check(ctx, "tok", Proof{}); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 1 {
		t.Errorf("覚えた答えを使っていない：%d 回", calls.Load())
	}
	// exp を過ぎたら、TTL の中でも覚えた答えは使わない
	now = now.Add(10 * time.Second)
	active = []byte(`{"active":false}`)
	if _, err := c.Check(ctx, "tok", Proof{}); !errors.Is(err, ErrInactive) {
		t.Errorf("exp の後：%v", err)
	}
	// 使えないことも覚える
	if _, err := c.Check(ctx, "tok", Proof{}); !errors.Is(err, ErrInactive) || calls.Load() != 2 {
		t.Errorf("使えない答えを覚えていない：%v %d", err, calls.Load())
	}
	// 読めない応答は覚えない。認可サーバーが直れば、次の問い合わせで受ける
	active = []byte(`{`)
	if _, err := c.Check(ctx, "broken", Proof{}); err == nil || errors.Is(err, ErrInactive) {
		t.Errorf("読めない応答：%v", err)
	}
	active = []byte(`{"active":true,"sub":"usr_1"}`)
	if _, err := c.Check(ctx, "broken", Proof{}); err != nil {
		t.Errorf("読めない応答を使えないと覚えた：%v", err)
	}
	// nbf の前に断ったトークンも、nbf を過ぎたら聞き直す
	active = []byte(`{"active":true,"sub":"usr_1","nbf":1767225620}`)
	if _, err := c.Check(ctx, "early", Proof{}); !errors.Is(err, ErrInactive) {
		t.Errorf("nbf の前：%v", err)
	}
	now = now.Add(10 * time.Second)
	if _, err := c.Check(ctx, "early", Proof{}); err != nil {
		t.Errorf("nbf の後も断った：%v", err)
	}
	calls.Store(2)
	// 覚えない設定なら毎回聞く
	c2 := &Client{Endpoint: s.URL, ClientID: "rs:1", ClientSecret: "s&cret"}
	_, _ = c2.Check(ctx, "tok", Proof{})
	_, _ = c2.Check(ctx, "tok", Proof{})
	if calls.Load() != 4 {
		t.Errorf("CacheTTL 0 で覚えた：%d", calls.Load())
	}
	// 覚えた答えでも、送信者制約は毎回確かめる
	active = []byte(`{"active":true,"sub":"usr_1","cnf":{"jkt":"k1"}}`)
	c3 := &Client{Endpoint: s.URL, ClientID: "rs:1", ClientSecret: "s&cret", CacheTTL: time.Minute}
	if _, err := c3.Check(ctx, "bound", Proof{DPoPJKT: "k1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c3.Check(ctx, "bound", Proof{DPoPJKT: "k2"}); !errors.Is(err, ErrInactive) {
		t.Errorf("覚えた答えで鍵を確かめていない：%v", err)
	}
}

func TestServerErrors(t *testing.T) {
	var calls atomic.Int32
	s := server(t, func() []byte { return []byte(`{}`) }, &calls)
	c := &Client{Endpoint: s.URL, ClientID: "wrong", ClientSecret: "x"}
	if _, err := c.Check(context.Background(), "tok", Proof{}); err == nil || errors.Is(err, ErrInactive) {
		t.Errorf("認証の誤りは、使えないトークンとは分ける：%v", err)
	}
	if _, err := (&Client{Endpoint: s.URL}).Check(context.Background(), "", Proof{}); !errors.Is(err, ErrInactive) {
		t.Errorf("空のトークン：%v", err)
	}
}

func TestDiscovery(t *testing.T) {
	var issuer, endpoint string
	idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": issuer, "introspection_endpoint": endpoint})
		case "/introspect":
			_, _ = w.Write([]byte(`{"active":true,"sub":"u"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()
	issuer = idp.URL
	ctx := context.Background()

	endpoint = idp.URL + "/introspect"
	c := &Client{Issuer: issuer, ClientID: "rs:1", ClientSecret: "s&cret", HTTP: idp.Client()}
	if tok, err := c.Check(ctx, "tok", Proof{}); err != nil || tok.Subject != "u" {
		t.Errorf("discovery：%v", err)
	}

	endpoint = "http" + idp.URL[len("https"):] + "/introspect"
	c = &Client{Issuer: issuer, ClientID: "rs:1", ClientSecret: "s&cret", HTTP: idp.Client()}
	if _, err := c.Check(ctx, "tok", Proof{}); err == nil || errors.Is(err, ErrInactive) {
		t.Errorf("http のエンドポイントを使った：%v", err)
	}

	endpoint = idp.URL + "/introspect"
	c = &Client{Issuer: issuer + "/x", ClientID: "rs:1", ClientSecret: "s&cret", HTTP: idp.Client()}
	if _, err := c.Check(ctx, "tok", Proof{}); err == nil {
		t.Error("issuer が違うのに使った")
	}
}

// 強さが分からないトークンは足りないとして扱い、ログインしないサービスアカウントには求めない。
func TestMeetsAAL(t *testing.T) {
	for _, tc := range []struct {
		body string
		n    int
		want bool
	}{
		{`{"active":true,"sub":"u","principal_type":"user","aal":2,"acr":"phr"}`, 2, true},
		{`{"active":true,"sub":"u","principal_type":"user","aal":2}`, 3, false},
		{`{"active":true,"sub":"u","principal_type":"user","aal":1}`, 2, false},
		{`{"active":true,"sub":"u","principal_type":"user"}`, 1, false},
		{`{"active":true,"sub":"u","principal_type":"user"}`, 0, true},
		{`{"active":true,"sub":"sva_1"}`, 2, false},
		{`{"active":true,"sub":"sva_1","principal_type":"service_account"}`, 2, true},
	} {
		var calls atomic.Int32
		s := server(t, func() []byte { return []byte(tc.body) }, &calls)
		c := &Client{Endpoint: s.URL, ClientID: "rs:1", ClientSecret: "s&cret", HTTP: s.Client()}
		tok, err := c.Check(context.Background(), "tok", Proof{})
		if err != nil {
			t.Fatal(err)
		}
		if got := tok.MeetsAAL(tc.n); got != tc.want {
			t.Errorf("%s：MeetsAAL(%d) = %t", tc.body, tc.n, got)
		}
	}
	if got := StepUpChallenge(2); got != `Bearer error="insufficient_user_authentication", error_description="a stronger authentication is required", acr_values="urn:iam:aal2"` {
		t.Error(got)
	}
}
