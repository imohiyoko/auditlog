package ssf_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/imohiyoko/imohiyoko-go/ssf"
)

func TestInbound(t *testing.T) {
	iam, err := ssf.LoadOrCreateSigner(filepath.Join(t.TempDir(), "iam.pem"))
	if err != nil {
		t.Fatal(err)
	}
	var fetches atomic.Int32
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fetches.Add(1); w.Write(iam.JWKS()) }))
	defer jwks.Close()
	const iss = "https://iam.example"
	var got []ssf.RiskSignal
	var fail error
	in := &ssf.Inbound{Issuer: iss, Audience: "sva_svc", PushToken: "push-secret", JWKSURI: jwks.URL,
		OnRisk: func(_ context.Context, s ssf.RiskSignal) error {
			if fail != nil {
				return fail
			}
			got = append(got, s)
			return nil
		}}
	now := time.Now()
	n := 0
	claims := func(mod func(map[string]any)) map[string]any {
		n++
		c := map[string]any{"iss": iss, "aud": "sva_svc", "iat": now.Unix(), "jti": fmt.Sprint("j", n),
			"sub_id": map[string]any{"format": "iss_sub", "iss": iss, "sub": "usr_1"},
			"events": map[string]any{ssf.EventRiskLevelChange: map[string]any{"principal": "USER", "current_level": "LOW",
				"risk_reason": "user_confirmed", "initiating_entity": "user", "event_timestamp": now.Unix()}}}
		if mod != nil {
			mod(c)
		}
		return c
	}
	post := func(body, token string) int {
		t.Helper()
		r := httptest.NewRequest("POST", "/ssf/answers", strings.NewReader(body))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		in.ServeHTTP(w, r)
		return w.Code
	}
	sign := func(c map[string]any) string {
		s, err := iam.Sign(c)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	ok := sign(claims(nil))
	if code := post(ok, "wrong"); code != 401 {
		t.Fatalf("wrong token: %d", code)
	}
	if code := post(ok, "push-secret"); code != 202 || len(got) != 1 {
		t.Fatalf("ok: %d %+v", code, got)
	}
	if s := got[0]; s.Subject != "usr_1" || s.Level != "LOW" || s.Reason != "user_confirmed" || s.Initiator != "user" || s.At.Unix() != now.Unix() {
		t.Fatalf("signal = %+v", s)
	}
	// 同じ jti は 1 度だけ。
	if code := post(ok, "push-secret"); code != 202 || len(got) != 1 {
		t.Fatalf("replay: %d %+v", code, got)
	}
	// 確かめられないものは 400。
	other, _ := ssf.LoadOrCreateSigner(filepath.Join(t.TempDir(), "other.pem"))
	forged, _ := other.Sign(claims(nil))
	for name, body := range map[string]string{
		"iss":       sign(claims(func(c map[string]any) { c["iss"] = "https://evil.example" })),
		"aud":       sign(claims(func(c map[string]any) { c["aud"] = []string{"sva_other"} })),
		"old":       sign(claims(func(c map[string]any) { c["iat"] = now.Add(-48 * time.Hour).Unix() })),
		"future":    sign(claims(func(c map[string]any) { c["iat"] = now.Add(time.Hour).Unix() })),
		"no jti":    sign(claims(func(c map[string]any) { delete(c, "jti") })),
		"tampered":  tamper(sign(claims(nil))),
		"malformed": "a.b",
	} {
		if code := post(body, "push-secret"); code != 400 {
			t.Errorf("%s: %d", name, code)
		}
	}
	// 知らない鍵（取り直したばかり）は、鍵の入れ替えかもしれないので送り直してもらう。
	if code := post(forged, "push-secret"); code != 503 {
		t.Fatalf("unknown kid: %d", code)
	}
	// aud は配列でもよい。ほかの IdP の人・ほかのイベントは受けて何もしない。
	if code := post(sign(claims(func(c map[string]any) { c["aud"] = []string{"x", "sva_svc"} })), "push-secret"); code != 202 || len(got) != 2 {
		t.Fatalf("aud array: %d %d", code, len(got))
	}
	if code := post(sign(claims(func(c map[string]any) {
		c["sub_id"] = map[string]any{"format": "iss_sub", "iss": "https://other", "sub": "usr_1"}
	})), "push-secret"); code != 202 || len(got) != 2 {
		t.Fatalf("foreign subject: %d %d", code, len(got))
	}
	if code := post(sign(claims(func(c map[string]any) {
		c["events"] = map[string]any{"https://schemas.openid.net/secevent/caep/event-type/device-compliance-change": map[string]any{"current_status": "compliant"}}
	})), "push-secret"); code != 202 || len(got) != 2 {
		t.Fatalf("other event: %d %d", code, len(got))
	}
	// 扱えなければ 503 で、送り直せば受ける。
	fail = errors.New("disk full")
	retry := sign(claims(nil))
	if code := post(retry, "push-secret"); code != 503 {
		t.Fatalf("failure: %d", code)
	}
	fail = nil
	if code := post(retry, "push-secret"); code != 202 || len(got) != 3 {
		t.Fatalf("retry: %d %d", code, len(got))
	}
	if f := fetches.Load(); f != 1 {
		t.Errorf("jwks fetched %d times", f)
	}
}

// tamper は署名を変えずに中身を書き換える。
func tamper(set string) string {
	p := strings.Split(set, ".")
	b, _ := base64.RawURLEncoding.DecodeString(p[1])
	b = []byte(strings.Replace(string(b), "usr_1", "usr_2", 1))
	return p[0] + "." + base64.RawURLEncoding.EncodeToString(b) + "." + p[2]
}

// 扱った jti は SeenDir に覚え、作り直した受け口（再起動）でも 2 度扱わない。
func TestInboundSeenDirSurvivesRestart(t *testing.T) {
	iam, _ := ssf.LoadOrCreateSigner(filepath.Join(t.TempDir(), "iam.pem"))
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(iam.JWKS()) }))
	defer jwks.Close()
	dir := filepath.Join(t.TempDir(), "seen")
	calls := 0
	mk := func() *ssf.Inbound {
		return &ssf.Inbound{Issuer: "https://iam.example", Audience: "a", PushToken: "p", JWKSURI: jwks.URL, SeenDir: dir,
			OnRisk: func(context.Context, ssf.RiskSignal) error { calls++; return nil }}
	}
	set, _ := iam.Sign(map[string]any{"iss": "https://iam.example", "aud": "a", "iat": time.Now().Unix(), "jti": "once",
		"sub_id": map[string]any{"format": "iss_sub", "iss": "https://iam.example", "sub": "usr_1"},
		"events": map[string]any{ssf.EventRiskLevelChange: map[string]any{"current_level": "LOW"}}})
	for range 2 {
		r := httptest.NewRequest("POST", "/ssf/answers", strings.NewReader(set))
		r.Header.Set("Authorization", "Bearer p")
		w := httptest.NewRecorder()
		mk().ServeHTTP(w, r)
		if w.Code != 202 {
			t.Fatalf("code %d", w.Code)
		}
	}
	if calls != 1 {
		t.Fatalf("handled %d times across restarts", calls)
	}
}

func TestSubjectAdder(t *testing.T) {
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 512)
		n, _ := r.Body.Read(b)
		calls = append(calls, r.Method+" "+r.URL.Path+" "+string(b[:n]))
		if strings.Contains(string(b[:n]), "usr_missing") {
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	a := &ssf.SubjectAdder{Issuer: srv.URL, StreamID: "st_1", Client: srv.Client()}
	ctx := context.Background()
	for range 2 {
		if err := a.Add(ctx, "usr_1"); err != nil {
			t.Fatal(err)
		}
	}
	if len(calls) != 1 || !strings.HasPrefix(calls[0], "POST /ssf/subjects:add ") || !strings.Contains(calls[0], `"stream_id":"st_1"`) ||
		!strings.Contains(calls[0], `"format":"iss_sub"`) || !strings.Contains(calls[0], `"sub":"usr_1"`) {
		t.Fatalf("calls = %v", calls)
	}
	if err := a.Add(ctx, "usr_missing"); err == nil {
		t.Fatal("404 should fail")
	}
}

// ClientID があれば、client credentials でトークンを取って付け、期限まで使い回す。401 なら次は取り直す。
func TestSubjectAdderToken(t *testing.T) {
	var tokens, adds atomic.Int32
	reject := atomic.Bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2/token":
			id, secret, _ := r.BasicAuth()
			_ = r.ParseForm()
			if id != "svc%3A1" || secret != "s%26cret" || r.Form.Get("grant_type") != "client_credentials" ||
				r.Form.Get("scope") != "ssf" || !strings.HasSuffix(r.Form.Get("resource"), "/ssf") {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			n := tokens.Add(1)
			fmt.Fprintf(w, `{"access_token":"tok%d","token_type":"Bearer","expires_in":3600}`, n)
		case "/ssf/subjects:add":
			adds.Add(1)
			if reject.Load() || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer tok") {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
		}
	}))
	defer srv.Close()
	a := ssf.NewSubjectAdder(srv.URL, "st_1", "svc:1", "s&cret")
	ctx := context.Background()
	if err := a.Add(ctx, "usr_1"); err != nil {
		t.Fatal(err)
	}
	if err := a.Add(ctx, "usr_2"); err != nil {
		t.Fatal(err)
	}
	if tokens.Load() != 1 || adds.Load() != 2 {
		t.Fatalf("tokens %d adds %d", tokens.Load(), adds.Load())
	}
	reject.Store(true)
	if err := a.Add(ctx, "usr_3"); err == nil {
		t.Fatal("401 should fail")
	}
	reject.Store(false)
	if err := a.Add(ctx, "usr_3"); err != nil || tokens.Load() != 2 {
		t.Fatalf("after 401: %v, tokens %d", err, tokens.Load())
	}
}

// TestSubjectAdderTokenPost は、client_secret_basic を断る IAM には client_secret_post でやり直し、token_type の無い応答も
// Bearer とみなすことを確かめる（mdm が使っていた golang.org/x/oauth2 の clientcredentials と同じ振る舞い）。
func TestSubjectAdderTokenPost(t *testing.T) {
	var basic, post atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2/token":
			_ = r.ParseForm()
			if _, _, ok := r.BasicAuth(); ok {
				basic.Add(1)
				w.WriteHeader(http.StatusUnauthorized)
				fmt.Fprint(w, `{"error":"invalid_client"}`)
				return
			}
			if r.PostForm.Get("client_id") != "svc:1" || r.PostForm.Get("client_secret") != "s&cret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			post.Add(1)
			fmt.Fprint(w, `{"access_token":"tok","expires_in":1}`)
		case "/ssf/subjects:add":
			if r.Header.Get("Authorization") != "Bearer tok" {
				w.WriteHeader(http.StatusUnauthorized)
			}
		}
	}))
	defer srv.Close()
	a := ssf.NewSubjectAdder(srv.URL, "st_1", "svc:1", "s&cret")
	ctx := context.Background()
	if err := a.Add(ctx, "usr_1"); err != nil {
		t.Fatal(err)
	}
	// expires_in が 1 秒なのでトークンは使い回さない。2 回目は post だけで取る。
	if err := a.Add(ctx, "usr_2"); err != nil {
		t.Fatal(err)
	}
	if basic.Load() != 1 || post.Load() != 2 {
		t.Fatalf("basic %d post %d", basic.Load(), post.Load())
	}
}

// TestSubjectAdderTokenPostFailure は、post でのやり直しが失敗したらその結果を返し、方式を覚えないこと、
// 渡された Client が転送を追う設定でもトークンの要求は転送しないことを確かめる。
func TestSubjectAdderTokenPostFailure(t *testing.T) {
	var basic, elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := r.BasicAuth(); ok {
			basic.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, other.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	a := &ssf.SubjectAdder{Issuer: srv.URL, StreamID: "st_1", Client: &http.Client{}, ClientID: "svc:1", ClientSecret: "s"}
	for i := 0; i < 2; i++ {
		err := a.Add(context.Background(), "usr_1")
		if err == nil || !strings.Contains(err.Error(), "307") {
			t.Fatalf("want the post retry's 307, got %v", err)
		}
	}
	if basic.Load() != 2 || elsewhere.Load() != 0 {
		t.Fatalf("basic %d elsewhere %d", basic.Load(), elsewhere.Load())
	}
}
