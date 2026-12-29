package extapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// provider は、リフレッシュトークンを一度しか使えない相手（freee と同じ動き）。
type provider struct {
	*httptest.Server
	mu        sync.Mutex
	n         int
	refresh   string // いま使えるリフレッシュトークン
	access    string
	forms     []url.Values
	calls     []string
	slow      chan struct{} // 閉じるまで、トークンの応答を待たせる
	started   chan struct{}
	tokenDown bool
	api       http.HandlerFunc
}

func newProvider(t *testing.T) *provider {
	p := &provider{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", p.token)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.calls = append(p.calls, r.Method+" "+r.URL.RequestURI())
		ok, api := r.Header.Get("Authorization") == "Bearer "+p.access, p.api
		p.mu.Unlock()
		if !ok {
			w.WriteHeader(401)
			return
		}
		if api != nil {
			api(w, r)
			return
		}
		fmt.Fprint(w, "ok")
	})
	p.Server = httptest.NewServer(mux)
	t.Cleanup(p.Close)
	return p
}

func (p *provider) token(w http.ResponseWriter, r *http.Request) {
	if p.slow != nil {
		p.started <- struct{}{}
		<-p.slow
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	_ = r.ParseForm()
	p.forms = append(p.forms, r.PostForm)
	if p.tokenDown {
		w.WriteHeader(503)
		return
	}
	if r.PostForm.Get("grant_type") == "refresh_token" && r.PostForm.Get("refresh_token") != p.refresh {
		w.WriteHeader(401)
		fmt.Fprint(w, `{"error":"invalid_grant"}`)
		return
	}
	p.n++
	p.access, p.refresh = fmt.Sprintf("a%d", p.n), fmt.Sprintf("r%d", p.n)
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": p.access, "refresh_token": p.refresh, "token_type": "bearer", "expires_in": 21600, "company_id": 1234567890})
}

func (p *provider) service() Service {
	return Service{Name: "books", BaseURL: p.URL + "/api", Auth: Auth{Type: AuthOAuth2, AuthorizeURL: p.URL + "/authorize", TokenURL: p.URL + "/token",
		RedirectURL: "http://127.0.0.1:1/callback", Scopes: []string{"read", "write"}, Params: map[string]string{"prompt": "select_company"}, Fields: []string{"company_id"}}}
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); defer c.mu.Unlock(); c.t = c.t.Add(d) }
func newClock() *clock               { return &clock{t: time.Now()} }
func must(t *testing.T, err error)   { t.Helper(); fatal(t, err != nil, err) }
func fatal(t *testing.T, b bool, v any) {
	t.Helper()
	if b {
		t.Fatal(v)
	}
}
func key(b byte) []byte { k := make([]byte, 32); k[0] = b; return k }

func connect(t *testing.T, cfg Config) *Client {
	t.Helper()
	c, err := New(cfg)
	must(t, err)
	must(t, c.SetApp(t.Context(), App{ClientID: "id", ClientSecret: "secret"}))
	l, err := c.Begin(t.Context())
	must(t, err)
	must(t, c.Finish(t.Context(), l, l.State, "code"))
	return c
}

func call(t *testing.T, c *Client, method, path, body string) (int, error) {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := c.NewRequest(t.Context(), method, path, r)
	if err != nil {
		return 0, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}

func TestLogin(t *testing.T) {
	p := newProvider(t)
	c, err := New(Config{Service: p.service(), Account: "x", Store: &MemoryStore{}, Key: key(1)})
	must(t, err)
	if _, err := call(t, c, "GET", "/me", ""); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("before: %v", err)
	}
	if _, err := c.Begin(t.Context()); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("begin without an app: %v", err)
	}
	must(t, c.SetApp(t.Context(), App{ClientID: "id", ClientSecret: "secret"}))
	l, err := c.Begin(t.Context())
	must(t, err)
	u, _ := url.Parse(l.URL)
	q := u.Query()
	for k, want := range map[string]string{"response_type": "code", "client_id": "id", "state": l.State, "scope": "read write", "prompt": "select_company", "code_challenge_method": "S256"} {
		if q.Get(k) != want {
			t.Errorf("%s = %q, want %q", k, q.Get(k), want)
		}
	}
	if strings.Contains(l.URL, l.Verifier) || strings.Contains(l.URL, "secret") {
		t.Error("the URL has a secret")
	}
	if err := c.Finish(t.Context(), l, "other", "code"); err == nil || len(p.forms) != 0 {
		t.Fatalf("a wrong state: %v", err)
	}
	must(t, c.Finish(t.Context(), l, l.State, "code"))
	if f := p.forms[0]; f.Get("code_verifier") != l.Verifier || f.Get("client_secret") != "secret" || f.Get("code") != "code" {
		t.Errorf("form = %v", f)
	}
	v, err := c.Info(t.Context())
	if err != nil || !v.Connected || v.Fields["company_id"] != "1234567890" {
		t.Errorf("info = %+v, %v", v, err)
	}
	if n, err := call(t, c, "GET", "/me?x=1", ""); n != 200 || err != nil {
		t.Errorf("call = %d, %v", n, err)
	}
	must(t, c.Disconnect(t.Context()))
	if v, _ := c.Info(t.Context()); v.Connected || !v.HasApp {
		t.Errorf("after disconnect: %+v", v)
	}
	must(t, c.Forget(t.Context()))
	if v, _ := c.Info(t.Context()); v.HasApp {
		t.Errorf("after forget: %+v", v)
	}
}

// 期限が来たとき、別々のプロセスに見立てた Client が同時に呼んでも、取り直しは1回だけ。
func TestRefreshOnce(t *testing.T) {
	p, clk, dir := newProvider(t), newClock(), t.TempDir()
	cfg := Config{Service: p.service(), Account: "x", Key: key(1), Now: clk.now}
	cfg.Store = DirStore{Dir: dir}
	connect(t, cfg)
	clk.add(6 * time.Hour)
	var wg sync.WaitGroup
	for range 20 {
		c, err := New(cfg)
		must(t, err)
		wg.Go(func() {
			if n, err := call(t, c, "GET", "/me", ""); n != 200 || err != nil {
				t.Errorf("call = %d, %v", n, err)
			}
		})
	}
	wg.Wait()
	if len(p.forms) != 2 {
		t.Errorf("%d token requests, want 2", len(p.forms))
	}
	files, _ := os.ReadDir(dir)
	for _, f := range files {
		b, _ := os.ReadFile(dir + "/" + f.Name())
		if strings.Contains(string(b), "secret") || strings.Contains(string(b), "access") {
			t.Errorf("%s is not sealed", f.Name())
		}
		if st, _ := f.Info(); st.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v", f.Name(), st.Mode())
		}
	}
	if len(files) != 2 {
		t.Errorf("files = %v", files)
	}
}

// 取り直しの途中で呼び出し元が諦めても、新しいリフレッシュトークンは保存される。
func TestRefreshSurvivesCancel(t *testing.T) {
	p, clk := newProvider(t), newClock()
	c := connect(t, Config{Service: p.service(), Account: "x", Store: &MemoryStore{}, Key: key(1), Now: clk.now})
	clk.add(6 * time.Hour)
	p.slow, p.started = make(chan struct{}), make(chan struct{}, 9)
	ctx, cancel := context.WithCancel(t.Context())
	req, err := c.NewRequest(ctx, "GET", "/me", nil)
	must(t, err)
	done := make(chan error)
	go func() { _, err := c.Do(req); done <- err }()
	<-p.started
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	close(p.slow)
	if n, err := call(t, c, "GET", "/me", ""); n != 200 || err != nil {
		t.Fatalf("after = %d, %v", n, err)
	}
	if len(p.forms) != 2 {
		t.Errorf("%d token requests, want 2", len(p.forms))
	}
}

func TestRefreshFailures(t *testing.T) {
	p, clk := newProvider(t), newClock()
	c := connect(t, Config{Service: p.service(), Account: "x", Store: &MemoryStore{}, Key: key(1), Now: clk.now})
	p.tokenDown = true
	clk.add(6*time.Hour - 30*time.Second) // 取り直す時刻は過ぎたが、期限の内
	if n, err := call(t, c, "GET", "/me", ""); n != 200 || err != nil {
		t.Errorf("within the lifetime = %d, %v", n, err)
	}
	clk.add(time.Minute)
	var te *TokenError
	if _, err := call(t, c, "GET", "/me", ""); !errors.As(err, &te) || te.Status != 503 || errors.Is(err, ErrReconnect) {
		t.Errorf("down = %v", err)
	}
	p.tokenDown = false
	if n, err := call(t, c, "GET", "/me", ""); n != 200 || err != nil {
		t.Errorf("back = %d, %v", n, err)
	}
	p.refresh = "revoked"
	clk.add(7 * time.Hour)
	if _, err := call(t, c, "GET", "/me", ""); !errors.Is(err, ErrReconnect) {
		t.Errorf("revoked = %v", err)
	}
}

// 401 では、読み取りだけを送り直す。書き込みは返し、次の要求が新しいトークンで通る。
func TestUnauthorized(t *testing.T) {
	p := newProvider(t)
	c := connect(t, Config{Service: p.service(), Account: "x", Store: &MemoryStore{}, Key: key(1)})
	p.access = "changed"
	if n, _ := call(t, c, "GET", "/me", ""); n != 200 || len(p.calls) != 2 {
		t.Errorf("GET = %d, %v", n, p.calls)
	}
	p.access, p.calls = "changed", nil
	if n, _ := call(t, c, "POST", "/deals", "{}"); n != 401 || len(p.calls) != 1 {
		t.Errorf("POST = %d, %v", n, p.calls)
	}
	if n, _ := call(t, c, "POST", "/deals", "{}"); n != 200 || len(p.calls) != 2 {
		t.Errorf("POST again = %d, %v", n, p.calls)
	}
}

func TestRetries(t *testing.T) {
	p := newProvider(t)
	c := connect(t, Config{Service: p.service(), Account: "x", Store: &MemoryStore{}, Key: key(1)})
	for _, v := range []struct {
		method, after string
		status, calls int
	}{{"GET", "0", 429, 3}, {"GET", "0", 503, 3}, {"GET", "3600", 429, 1}, {"POST", "0", 429, 1}, {"GET", "0", 403, 1}, {"GET", "0", 500, 1}} {
		p.calls = nil
		p.api = func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", v.after)
			w.WriteHeader(v.status)
		}
		if n, err := call(t, c, v.method, "/x", ""); n != v.status || err != nil || len(p.calls) != v.calls {
			t.Errorf("%+v: %d, %v, %v", v, n, err, p.calls)
		}
	}
}

// 認証情報は、接続先の外に出さない。
func TestStaysInside(t *testing.T) {
	p := newProvider(t)
	leaked := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked = true }))
	defer other.Close()
	var seen []Call
	c := connect(t, Config{Service: p.service(), Account: "x", Store: &MemoryStore{}, Key: key(1), HTTP: &http.Client{},
		OnCall: func(_ context.Context, v Call) { seen = append(seen, v) }})
	for _, u := range []string{other.URL + "/api/me", p.URL + "/token", p.URL + "/apix", p.URL + "/api/../token", p.URL + "/api/%2e%2e/token", p.URL + "/api/..%2ftoken",
		strings.Replace(p.URL, "http://", "http://u:p@", 1) + "/api/me", strings.Replace(p.URL, "http://", "https://", 1) + "/api/me"} {
		req, err := http.NewRequest("GET", u, nil)
		must(t, err)
		if _, err := c.Do(req); !errors.Is(err, ErrOutside) {
			t.Errorf("%s: %v", u, err)
		}
	}
	if _, err := c.NewRequest(t.Context(), "GET", "me", nil); err == nil {
		t.Error("a path without / is accepted")
	}
	p.api = func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, http.StatusFound) }
	if n, err := call(t, c, "GET", "/me?name=taro", ""); n != 302 || err != nil || leaked {
		t.Errorf("redirect = %d, %v, leaked %v", n, err, leaked)
	}
	if len(seen) != 1 || seen[0].Path != "/api/me" || seen[0].Status != 302 {
		t.Errorf("calls = %+v", seen)
	}
}

// 接続ごと、鍵ごとに分かれる。
func TestSeparation(t *testing.T) {
	p, s := newProvider(t), &MemoryStore{}
	cfg := Config{Service: p.service(), Account: "org_a", Store: s, Key: key(1)}
	connect(t, cfg)
	cfg.Account = "org_b"
	b, err := New(cfg)
	must(t, err)
	if v, err := b.Info(t.Context()); v.HasApp || err != nil {
		t.Errorf("another account: %+v, %v", v, err)
	}
	s.m["books/org_b"] = s.m["books/org_a"]
	if _, err := b.Info(t.Context()); err == nil {
		t.Error("a value of another account was opened")
	}
	cfg.Account, cfg.Key = "org_a", key(2)
	other, err := New(cfg)
	must(t, err)
	if _, err := other.Info(t.Context()); err == nil {
		t.Error("opened with another key")
	}
	if err := other.SetApp(t.Context(), App{ClientID: "x"}); err == nil {
		t.Error("overwritten with another key")
	}
}

func TestKeyAndClientCredentials(t *testing.T) {
	var got http.Header
	var form url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = r.ParseForm()
			form = r.PostForm
			id, secret, _ := r.BasicAuth()
			form.Set("basic", id+":"+secret)
			fmt.Fprint(w, `{"access_token":"cc","token_type":"Bearer"}`)
			return
		}
		got = r.Header
	}))
	defer srv.Close()
	for _, v := range []struct {
		auth         Auth
		header, want string
	}{{Auth{Type: AuthKey}, "Authorization", "Bearer k"}, {Auth{Type: AuthKey, Header: "X-Api-Key"}, "X-Api-Key", "k"}, {Auth{Type: AuthKey, Prefix: "Token "}, "Authorization", "Token k"},
		{Auth{Type: AuthClientCredentials, TokenURL: srv.URL + "/token", SecretIn: "basic", Params: map[string]string{"audience": "aud"}}, "Authorization", "Bearer cc"}} {
		c, err := New(Config{Service: Service{Name: "s", BaseURL: srv.URL, Auth: v.auth}, Account: "x", Store: &MemoryStore{}, Key: key(1)})
		must(t, err)
		if _, err := call(t, c, "GET", "/x", ""); !errors.Is(err, ErrNotConnected) {
			t.Errorf("before = %v", err)
		}
		must(t, c.SetApp(t.Context(), App{Key: "k", ClientID: "id", ClientSecret: "se:cret"}))
		if n, err := call(t, c, "GET", "/x", ""); n != 200 || err != nil || got.Get(v.header) != v.want {
			t.Errorf("%+v: %d, %v, %v", v.auth, n, err, got)
		}
	}
	if form.Get("grant_type") != "client_credentials" || form.Get("audience") != "aud" || form.Get("basic") != "id:se%3Acret" || form.Has("client_secret") {
		t.Errorf("form = %v", form)
	}
}

func TestParseServices(t *testing.T) {
	f, err := os.Open("examples/services.json")
	must(t, err)
	defer f.Close()
	all, err := ParseServices(f)
	if err != nil || all["freee"].Name != "freee" || all["freee"].Auth.Fields[0] != "company_id" {
		t.Fatalf("%+v, %v", all, err)
	}
	for _, bad := range []string{
		`{"A":{"base_url":"https://a.example","auth":{"type":"key"}}}`,
		`{"a":{"base_url":"http://a.example","auth":{"type":"key"}}}`,
		`{"a":{"base_url":"https://a.example","auth":{"type":"none"}}}`,
		`{"a":{"base_url":"https://a.example","auth":{"type":"key"},"secret":"x"}}`,
		`{"a":{"base_url":"https://a.example","auth":{"type":"client_credentials"}}}`,
		`{"a":{"base_url":"https://a.example","auth":{"type":"oauth2","authorize_url":"https://a.example","token_url":"https://a.example"}}}`,
		`{"a":{"base_url":"https://a.example","auth":{"type":"client_credentials","token_url":"https://a.example","params":{"client_id":"x"}}}}`,
	} {
		if _, err := ParseServices(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// つながらないときのエラーにも、クエリを載せない。
func TestOnCallErrHasNoQuery(t *testing.T) {
	p := newProvider(t)
	var seen []Call
	c := connect(t, Config{Service: p.service(), Account: "x", Store: &MemoryStore{}, Key: key(1), HTTP: &http.Client{},
		OnCall: func(_ context.Context, v Call) { seen = append(seen, v) }})
	p.api = func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }
	if _, err := call(t, c, "GET", "/me?name=taro", ""); err == nil {
		t.Fatal("want an error")
	}
	if len(seen) == 0 || seen[0].Err == nil || strings.Contains(seen[0].Err.Error(), "taro") {
		t.Errorf("calls = %+v", seen)
	}
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// 包まれた url.Error や、読めない Location の解析エラーにも、クエリを載せない。元のエラーの種類は errors.Is で分かる。
func TestOnCallErrHidesNestedURL(t *testing.T) {
	cause := errors.New("proxy said no to https://x.example/?name=taro")
	for name, tr := range map[string]transportFunc{
		"nested": func(r *http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("transport: %w", &url.Error{Op: "Get", URL: r.URL.String(), Err: cause})
		},
		"location": func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 302, Header: http.Header{"Location": {"/%zz?name=taro"}}, Body: http.NoBody, Request: r}, nil
		},
		"timeout": func(*http.Request) (*http.Response, error) { return nil, context.DeadlineExceeded },
	} {
		p := newProvider(t)
		var seen []Call
		c := connect(t, Config{Service: p.service(), Account: "x", Store: &MemoryStore{}, Key: key(1),
			HTTP: &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
				if !strings.HasSuffix(r.URL.Path, "/me") {
					return http.DefaultTransport.RoundTrip(r) // 許可の手続き
				}
				return tr(r)
			})},
			OnCall: func(_ context.Context, v Call) { seen = append(seen, v) }})
		if _, err := call(t, c, "GET", "/me?name=taro", ""); err == nil {
			t.Fatalf("%s: want an error", name)
		}
		if len(seen) == 0 || seen[0].Err == nil || strings.Contains(seen[0].Err.Error(), "taro") {
			t.Fatalf("%s: calls = %+v", name, seen)
		}
		if name == "nested" && !errors.Is(seen[0].Err, cause) || name == "timeout" && !errors.Is(seen[0].Err, context.DeadlineExceeded) {
			t.Errorf("%s: the cause is lost: %v", name, seen[0].Err)
		}
	}
}
