package bff

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var testKey = []byte("0123456789abcdef0123456789abcdef")

// browser は Cookie を覚えて送る、テスト用のブラウザ。
type browser struct {
	t       *testing.T
	m       *Manager
	cookies map[string]*http.Cookie
}

func (b *browser) do(h http.HandlerFunc, method, target string, header http.Header, body string) *httptest.ResponseRecorder {
	b.t.Helper()
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, target, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		r = httptest.NewRequest(method, target, nil)
	}
	for k, v := range header {
		r.Header[k] = v
	}
	for _, c := range b.cookies {
		r.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	}
	w := httptest.NewRecorder()
	h(w, r)
	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c
		}
	}
	return w
}

func newManager(t *testing.T, o *op, mod func(*Config)) (*Manager, *browser, *atomic.Int64) {
	t.Helper()
	var offset atomic.Int64 // 時計を進める
	c := o.client()
	c.Now = func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
	cfg := Config{Client: c, Store: NewMemoryStore(), Key: testKey}
	if mod != nil {
		mod(&cfg)
	}
	m, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return m, &browser{t: t, m: m, cookies: map[string]*http.Cookie{}}, &offset
}

// login はログインの往復をして、Callback の答えを返す。
func login(t *testing.T, o *op, b *browser, returnTo string) *httptest.ResponseRecorder {
	t.Helper()
	w := b.do(b.m.Login, "GET", "https://app.example/auth/login?return_to="+url.QueryEscape(returnTo), nil, "")
	if w.Code != http.StatusSeeOther {
		t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	code, q := o.authorize(t, w.Header().Get("Location"))
	return b.do(b.m.Callback, "GET", "https://app.example/auth/callback?"+url.Values{"code": {code}, "state": {q.Get("state")}}.Encode(), nil, "")
}

func protected(m *Manager) http.HandlerFunc {
	return m.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, err := m.Session(r)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		_, _ = w.Write([]byte(s.Subject + " " + s.Tokens.AccessToken))
	})).ServeHTTP
}

func TestSessionFlow(t *testing.T) {
	o := newOP(t)
	m, b, clock := newManager(t, o, nil)

	w := login(t, o, b, "/deals/1?tab=a")
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/deals/1?tab=a" {
		t.Fatalf("callback: %d %q %s", w.Code, w.Header().Get("Location"), w.Body)
	}
	c := b.cookies["__Host-session"]
	if c == nil || !c.HttpOnly || !c.Secure || c.Path != "/" || c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("session cookie: %+v", c)
	}
	if _, ok := b.cookies["__Host-session_flow"]; ok {
		t.Error("ログインの途中の Cookie が残った")
	}
	// 保存先には Cookie の値もトークンも平文で置かない
	rec, err := m.cfg.Store.Get(ctx(), keyOf(c.Value))
	if err != nil || rec.SID != "ses_1" || rec.Subject != "usr_1" || strings.Contains(string(rec.Data), "rt1") || rec.Key == c.Value {
		t.Fatalf("record: %+v %v", rec, err)
	}

	if w := b.do(protected(m), "GET", "https://app.example/api/me", nil, ""); w.Body.String() != "usr_1 at1" {
		t.Fatalf("api: %d %s", w.Code, w.Body)
	}
	// 期限が近づくと取り直す
	clock.Store(int64(290 * time.Second))
	if w := b.do(protected(m), "GET", "https://app.example/api/me", nil, ""); w.Body.String() != "usr_1 at2" {
		t.Fatalf("refresh: %d %s", w.Code, w.Body)
	}
	// 外への要求にトークンを付ける
	r := httptest.NewRequest("GET", "https://app.example/api/me", nil)
	r.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	out, _ := http.NewRequest("GET", "https://api.example/v1/deals", nil)
	if _, err := m.Authorize(r, out); err != nil || out.Header.Get("Authorization") != "Bearer at2" {
		t.Fatalf("authorize: %v %q", err, out.Header.Get("Authorization"))
	}

	// ログアウト：別のサイトからは断る
	if w := b.do(m.Logout, "POST", "https://app.example/auth/logout", http.Header{"Sec-Fetch-Site": {"cross-site"}}, ""); w.Code != http.StatusForbidden {
		t.Fatalf("cross-site logout: %d", w.Code)
	}
	if w := b.do(m.Logout, "GET", "https://app.example/auth/logout", nil, ""); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET logout: %d", w.Code)
	}
	if w := b.do(m.Logout, "POST", "https://app.example/auth/logout", http.Header{"Sec-Fetch-Site": {"same-origin"}}, ""); w.Code != http.StatusNoContent {
		t.Fatalf("logout: %d", w.Code)
	}
	if !slices.Contains(o.revoked, "rt1") {
		t.Errorf("リフレッシュトークンを失効させなかった：%v", o.revoked)
	}
	if _, ok := b.cookies["__Host-session"]; ok {
		t.Error("Cookie が残った")
	}
	if _, err := m.cfg.Store.Get(ctx(), keyOf(c.Value)); !errors.Is(err, ErrNotFound) {
		t.Error("保存先に残った")
	}
	// 消えた Cookie をまた送っても使えない
	b.cookies[c.Name] = c
	if w := b.do(protected(m), "GET", "https://app.example/api/me", nil, ""); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "login_required") {
		t.Fatalf("after logout: %d %s", w.Code, w.Body)
	}
}

func TestCallbackChecks(t *testing.T) {
	o := newOP(t)
	_, b, _ := newManager(t, o, nil)
	start := func() (code, state string) {
		w := b.do(b.m.Login, "GET", "https://app.example/auth/login", nil, "")
		code, q := o.authorize(t, w.Header().Get("Location"))
		return code, q.Get("state")
	}
	cb := func(v url.Values) int {
		return b.do(b.m.Callback, "GET", "https://app.example/auth/callback?"+v.Encode(), nil, "").Code
	}

	code, _ := start()
	if got := cb(url.Values{"code": {code}, "state": {"other"}}); got != http.StatusBadRequest {
		t.Errorf("state が違う：%d", got)
	}
	code, state := start()
	delete(b.cookies, "__Host-session_flow")
	if got := cb(url.Values{"code": {code}, "state": {state}}); got != http.StatusBadRequest {
		t.Errorf("途中の Cookie が無い：%d", got)
	}
	code, state = start()
	f := b.cookies["__Host-session_flow"]
	f.Value = f.Value[:len(f.Value)-2] + "AA"
	if got := cb(url.Values{"code": {code}, "state": {state}}); got != http.StatusBadRequest {
		t.Errorf("途中の Cookie を書き換えた：%d", got)
	}
	_, state = start()
	if got := cb(url.Values{"error": {"access_denied"}, "state": {state}}); got != http.StatusUnauthorized {
		t.Errorf("プロバイダーが断った：%d", got)
	}
	if _, ok := b.cookies["__Host-session"]; ok {
		t.Error("失敗したのにセッションができた")
	}
	// 別の Manager の鍵で封をしたものは開けない（用途の取り違えも同じ）
	if _, err := b.m.seal.open(b.m.seal.seal([]byte("x"), []byte("session:a")), []byte(b.m.flow)); err == nil {
		t.Error("別の用途の封を開けた")
	}
}

func TestLoginReplacesSession(t *testing.T) {
	o := newOP(t)
	m, b, _ := newManager(t, o, nil)
	login(t, o, b, "/")
	first := b.cookies["__Host-session"].Value
	login(t, o, b, "/")
	if b.cookies["__Host-session"].Value == first {
		t.Fatal("ログインし直しても Cookie の値が変わらない")
	}
	if _, err := m.cfg.Store.Get(ctx(), keyOf(first)); !errors.Is(err, ErrNotFound) {
		t.Error("前のセッションが残った")
	}
}

func TestReauthOptions(t *testing.T) {
	o := newOP(t)
	_, b, _ := newManager(t, o, nil)
	w := b.do(b.m.Login, "GET", "https://app.example/auth/login?max_age=0", nil, "")
	u, _ := url.Parse(w.Header().Get("Location"))
	if u.Query().Get("max_age") != "1" || u.Query().Get("prompt") != "login" {
		t.Errorf("max_age=0：%s", u.RawQuery)
	}
	w = b.do(b.m.Login, "GET", "https://app.example/auth/login?max_age=999999", nil, "")
	u, _ = url.Parse(w.Header().Get("Location"))
	if u.Query().Has("max_age") {
		t.Errorf("大きすぎる max_age を通した：%s", u.RawQuery)
	}
}

func TestSafeReturn(t *testing.T) {
	for in, want := range map[string]string{
		"":                     "/",
		"/a/b?c=d#e":           "/a/b?c=d#e",
		"//evil.example/":      "/",
		`/\evil.example/`:      "/",
		"https://evil.example": "/",
		"javascript:alert(1)":  "/",
		"a/b":                  "/",
		"/a\r\nSet-Cookie:x":   "/",
	} {
		if got := safeReturn(in); got != want {
			t.Errorf("%q：%q", in, got)
		}
	}
}

func TestStrictCookie(t *testing.T) {
	o := newOP(t)
	_, b, _ := newManager(t, o, func(c *Config) { c.SameSite = http.SameSiteStrictMode })
	w := login(t, o, b, `/x?a="><script>`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `url=/x?a=&#34;&gt;&lt;script&gt;`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if c := b.cookies["__Host-session"]; c == nil || c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("%+v", c)
	}
	if f := w.Result().Cookies(); len(f) == 0 {
		t.Fatal("no cookies")
	}
}

func TestRefreshFailureEndsSession(t *testing.T) {
	o := newOP(t)
	m, b, clock := newManager(t, o, nil)
	login(t, o, b, "/")
	o.mu.Lock()
	o.refreshOut = nil
	o.mu.Unlock()
	// プロバイダーが rt1 を失効させた
	s, _ := m.load(ctx(), reqWith(b))
	s.Tokens.RefreshToken = "revoked"
	_ = m.save(ctx(), s)
	clock.Store(int64(299 * time.Second))
	if _, err := m.Session(reqWith(b)); !errors.Is(err, ErrNoSession) {
		t.Fatalf("%v", err)
	}
	if _, err := m.cfg.Store.Get(ctx(), s.key); !errors.Is(err, ErrNotFound) {
		t.Error("セッションが残った")
	}
}

func reqWith(b *browser) *http.Request {
	r := httptest.NewRequest("GET", "https://app.example/api", nil)
	for _, c := range b.cookies {
		r.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	}
	return r
}

func TestSessionExpires(t *testing.T) {
	o := newOP(t)
	m, b, clock := newManager(t, o, func(c *Config) { c.Lifetime = time.Hour })
	login(t, o, b, "/")
	clock.Store(int64(time.Hour))
	if _, err := m.Session(reqWith(b)); !errors.Is(err, ErrNoSession) {
		t.Fatalf("%v", err)
	}
}

func TestOnLogin(t *testing.T) {
	o := newOP(t)
	_, b, _ := newManager(t, o, func(c *Config) {
		c.OnLogin = func(_ context.Context, s *Session) error { return errors.New("no") }
	})
	if w := login(t, o, b, "/"); w.Code != http.StatusForbidden {
		t.Fatalf("%d", w.Code)
	}
	if _, ok := b.cookies["__Host-session"]; ok || !slices.Contains(o.revoked, "rt1") {
		t.Errorf("cookie=%v revoked=%v", ok, o.revoked)
	}

	m, b, _ := newManager(t, o, func(c *Config) {
		c.OnLogin = func(_ context.Context, s *Session) error { s.Data = map[string]string{"org": "org_1"}; return nil }
	})
	login(t, o, b, "/")
	s, err := m.Session(reqWith(b))
	if err != nil || s.Data["org"] != "org_1" {
		t.Fatalf("%+v %v", s, err)
	}
	s.Data["org"] = "org_2"
	if err := m.Update(ctx(), s); err != nil {
		t.Fatal(err)
	}
	if s, _ := m.Session(reqWith(b)); s.Data["org"] != "org_2" {
		t.Errorf("%+v", s.Data)
	}
}

func TestBackChannelLogout(t *testing.T) {
	o := newOP(t)
	var reasons []string
	m, b, _ := newManager(t, o, func(c *Config) {
		c.OnLogout = func(_ context.Context, s *Session, reason string) { reasons = append(reasons, reason+":"+s.SID) }
	})
	login(t, o, b, "/")
	other := &browser{t: t, m: m, cookies: map[string]*http.Cookie{}}
	login(t, o, other, "/")

	lt := o.sign(map[string]any{"typ": "logout+jwt"}, map[string]any{"iss": o.issuer(), "aud": "app", "iat": time.Now().Unix(),
		"jti": "j1", "sid": "ses_1", "events": map[string]any{logoutEvent: map[string]any{}}})
	post := func(tok string) int {
		return b.do(m.BackChannelLogout, "POST", "https://app.example/auth/backchannel-logout", nil, url.Values{"logout_token": {tok}}.Encode()).Code
	}
	if got := post("x.y.z"); got != http.StatusBadRequest {
		t.Errorf("壊れたトークン：%d", got)
	}
	if got := post(lt); got != http.StatusOK {
		t.Fatalf("logout: %d", got)
	}
	for _, br := range []*browser{b, other} {
		if _, err := m.Session(reqWith(br)); !errors.Is(err, ErrNoSession) {
			t.Errorf("同じ sid のセッションが残った：%v", err)
		}
	}
	if got := post(lt); got != http.StatusBadRequest {
		t.Errorf("再送を受けた：%d", got)
	}
	if !slices.Equal(reasons, []string{"backchannel:ses_1"}) {
		t.Errorf("%v", reasons)
	}
}

func TestNewChecks(t *testing.T) {
	o := newOP(t)
	for name, cfg := range map[string]Config{
		"鍵が短い":      {Client: o.client(), Store: NewMemoryStore(), Key: []byte("short")},
		"保存先が無い":    {Client: o.client(), Key: testKey},
		"http の戻り先": {Client: &Client{Issuer: o.issuer(), RedirectURL: "http://app.example/cb"}, Store: NewMemoryStore(), Key: testKey},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s：受け付けた", name)
		}
	}
	m, err := New(Config{Client: &Client{Issuer: o.issuer(), RedirectURL: "http://localhost:8080/cb"}, Store: NewMemoryStore(), Key: testKey})
	if err != nil || m.cookie != "session" {
		t.Fatalf("localhost: %v", err)
	}
}

func TestMemoryStore(t *testing.T) {
	s := NewMemoryStore()
	exp := time.Now().Add(time.Hour)
	_ = s.Put(ctx(), Record{Key: "a", Subject: "u1", SID: "s1", Expires: exp})
	_ = s.Put(ctx(), Record{Key: "b", Subject: "u1", SID: "s2", Expires: exp})
	_ = s.Put(ctx(), Record{Key: "c", Subject: "u2", SID: "s3", Expires: exp})
	_ = s.DeleteBy(ctx(), "u1", "s1")
	if _, err := s.Get(ctx(), "a"); !errors.Is(err, ErrNotFound) {
		t.Error("sid で消えない")
	}
	if _, err := s.Get(ctx(), "b"); err != nil {
		t.Error("sid があるのに sub で消した")
	}
	_ = s.DeleteBy(ctx(), "u1", "")
	if _, err := s.Get(ctx(), "b"); !errors.Is(err, ErrNotFound) {
		t.Error("sub で消えない")
	}
	if _, err := s.Get(ctx(), "c"); err != nil {
		t.Error("ほかの人のセッションを消した")
	}
	_ = s.DeleteBy(ctx(), "", "")
	if _, err := s.Get(ctx(), "c"); err != nil {
		t.Error("空の条件で消した")
	}
}

// plainStore は Replacer を実装していない Store。
type plainStore struct{ Store }

// 取り直しや Update の間にログアウトしたセッションを、作り直さない。
func TestLogoutDuringRefresh(t *testing.T) {
	for name, plain := range map[string]bool{"Replacer": false, "Get と Put": true} {
		t.Run(name, func(t *testing.T) {
			o := newOP(t)
			m, b, clock := newManager(t, o, func(c *Config) {
				if plain {
					c.Store = plainStore{c.Store}
				}
			})
			login(t, o, b, "/")
			s, err := m.load(ctx(), reqWith(b))
			if err != nil {
				t.Fatal(err)
			}
			o.mu.Lock()
			o.refreshOut = map[string]any{"refresh_token": "rt2"}
			o.onRefresh = func() { _ = m.cfg.Store.DeleteBy(ctx(), "usr_1", "ses_1") }
			o.mu.Unlock()
			clock.Store(int64(290 * time.Second))
			if _, err := m.Session(reqWith(b)); !errors.Is(err, ErrNoSession) {
				t.Errorf("session: %v", err)
			}
			if err := m.Update(ctx(), s); !errors.Is(err, ErrNoSession) {
				t.Errorf("update: %v", err)
			}
			if _, err := m.cfg.Store.Get(ctx(), s.key); !errors.Is(err, ErrNotFound) {
				t.Error("消えたセッションが戻った")
			}
			if !slices.Contains(o.revoked, "rt2") {
				t.Errorf("取り直したトークンが残った：%v", o.revoked)
			}
		})
	}
}

// auth_time の無いログインを、今認証したことにしない。
func TestMissingAuthTime(t *testing.T) {
	o := newOP(t)
	o.idClaims = func(url.Values) map[string]any { return map[string]any{"auth_time": nil} }
	m, b, _ := newManager(t, o, nil)
	login(t, o, b, "/")
	s, err := m.Session(reqWith(b))
	if err != nil || !s.AuthTime.IsZero() {
		t.Fatalf("%v %v", s, err)
	}
}
