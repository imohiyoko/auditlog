package bff

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrNoSession は、要求にログイン中のセッションが無いこと（無い・期限切れ・消された・更新できない）。
var ErrNoSession = errors.New("bff: no session")

// Config は画面のセッションの設定。
type Config struct {
	// Client はプロバイダーとのやりとり。Client.RedirectURL の道で Callback を呼ぶ。
	Client *Client
	// Store はセッションの保存先。
	Store Store
	// Key は封をする鍵（32 バイト）。ログインの往復の Cookie と、保存先のセッションの中身に使う。
	Key []byte
	// Name は Cookie の名前のもと（既定 "session"）。https なら __Host- を付ける。
	Name string
	// Lifetime はセッションの長さの上限（既定 12 時間）。更新しても延びない。
	Lifetime time.Duration
	// SameSite はセッションの Cookie の SameSite（既定 Lax）。Strict にすると、ログインの後の戻りを
	// 同じオリジンからの移動にするため、Callback は短いページを返して移る。
	SameSite http.SameSite
	// AuthOptions は、ログインの要求ごとの追加（iam の org、直近の認証の max_age など）。nil なら、
	// 要求のクエリの max_age（1 日まで）と prompt=login だけを使う。
	AuthOptions func(r *http.Request) AuthOptions
	// OnLogin はセッションを作る前に呼ぶ。エラーを返すとログインを断る（403）。Session.Data に値を足せる。
	OnLogin func(ctx context.Context, s *Session) error
	// OnLogout はセッションを消した後に呼ぶ（監査ログなど）。reason は "logout" か "backchannel"。
	OnLogout func(ctx context.Context, s *Session, reason string)
}

// Session はログイン中の 1 つのセッション。
type Session struct {
	Subject string    `json:"sub"`
	SID     string    `json:"sid,omitempty"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
	// AuthTime は最後に認証した時刻（ID トークンの auth_time）。プロバイダーが auth_time を出さなければゼロ
	// （いつ認証したか分からない。直近の認証を求める判定は通さないこと）。
	AuthTime time.Time `json:"auth_time"`
	// Claims はログインのときの ID トークンの中身（email など）。
	Claims json.RawMessage `json:"claims"`
	// Data は使う側が持たせる値（会社の ID など）。
	Data map[string]string `json:"data,omitempty"`

	Tokens  Tokens `json:"tokens"`
	DPoPKey []byte `json:"dpop_key,omitempty"`

	key string // 保存先の Key
}

// Manager はログイン・ログアウトの道と、要求のセッションを扱う。
type Manager struct {
	cfg    Config
	seal   *sealer
	secure bool
	cookie string
	flow   string
	locks  [64]sync.Mutex // Key で分ける。同じセッションの更新を 1 つずつにする（リフレッシュトークンの回転で取り違えない）

	jtiMu sync.Mutex
	jtis  map[string]time.Time // 受けた Back-Channel Logout の jti と、覚えておく期限
}

func (m *Manager) lock(key string) *sync.Mutex {
	b, _ := hex.DecodeString(key[:2])
	return &m.locks[int(b[0])%len(m.locks)]
}

// New は Manager を作る。
func New(cfg Config) (*Manager, error) {
	if cfg.Client == nil || cfg.Store == nil {
		return nil, errors.New("bff: Client and Store are required")
	}
	s, err := newSealer(cfg.Key)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(cfg.Client.RedirectURL)
	if err != nil || u.Host == "" {
		return nil, errors.New("bff: Client.RedirectURL must be an absolute URL")
	}
	secure := u.Scheme == "https"
	if !secure && !(u.Scheme == "http" && loopback(u.Hostname())) {
		return nil, errors.New("bff: Client.RedirectURL must be https (http is allowed only for localhost)")
	}
	if cfg.Name == "" {
		cfg.Name = "session"
	}
	if cfg.Lifetime <= 0 {
		cfg.Lifetime = 12 * time.Hour
	}
	if cfg.SameSite == 0 || cfg.SameSite == http.SameSiteDefaultMode {
		cfg.SameSite = http.SameSiteLaxMode
	}
	m := &Manager{cfg: cfg, seal: s, secure: secure, cookie: cfg.Name, flow: cfg.Name + "_flow"}
	if secure {
		m.cookie, m.flow = "__Host-"+m.cookie, "__Host-"+m.flow
	}
	return m, nil
}

func (m *Manager) setCookie(w http.ResponseWriter, name, value string, maxAge int, sameSite http.SameSite) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true, Secure: m.secure, SameSite: sameSite})
}

// safeReturn は、戻り先を同じオリジンのパスに限る（開いたリダイレクトを防ぐ）。
func safeReturn(s string) string {
	if s == "" || !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.HasPrefix(s, `/\`) || strings.ContainsAny(s, "\r\n\t") {
		return "/"
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "" || u.Host != "" {
		return "/"
	}
	return s
}

func noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
}

func (m *Manager) authOptions(r *http.Request) AuthOptions {
	if m.cfg.AuthOptions != nil {
		return m.cfg.AuthOptions(r)
	}
	var o AuthOptions
	if n, err := strconv.ParseInt(r.URL.Query().Get("max_age"), 10, 64); err == nil && n >= 0 && n <= 86400 {
		o.MaxAge = n
		if n == 0 {
			// max_age=0 は今すぐログインし直すこと。prompt=login で求め、auth_time を確かめるために 1 秒として送る
			o.MaxAge, o.Prompt = 1, "login"
		}
	}
	o.ACRValues = acrValues(r.URL.Query().Get("acr_values"))
	return o
}

// acrValues は、クエリの acr_values（空白で区切った値）を読む。長すぎるものや、RFC 6749 のスコープの値に使えない文字があるものは捨てる。
func acrValues(s string) []string {
	if len(s) > 256 {
		return nil
	}
	vs := strings.Fields(s)
	for _, v := range vs {
		if strings.ContainsFunc(v, func(c rune) bool { return c < 0x21 || c > 0x7e || c == '"' || c == '\\' }) {
			return nil
		}
	}
	return vs
}

// Login はログインを始める（GET）。クエリの return_to は、ログインの後に戻る同じオリジンのパス。
func (m *Manager) Login(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	authURL, ar, err := m.cfg.Client.AuthURL(r.Context(), m.authOptions(r))
	if err != nil {
		http.Error(w, "ログインを始められませんでした。時間をおいてお試しください。", http.StatusBadGateway)
		return
	}
	ar.ReturnTo = safeReturn(r.URL.Query().Get("return_to"))
	b, err := json.Marshal(ar)
	if err != nil {
		http.Error(w, "ログインを始められませんでした。", http.StatusInternalServerError)
		return
	}
	// 戻りはプロバイダーからの移動なので Lax にする（Strict では送られない）
	m.setCookie(w, m.flow, base64.RawURLEncoding.EncodeToString(m.seal.seal(b, []byte(m.flow))), 600, http.SameSiteLaxMode)
	http.Redirect(w, r, authURL, http.StatusSeeOther)
}

// Callback はプロバイダーからの戻り（GET）。code をトークンに換えてセッションを作り、戻り先へ移る。
func (m *Manager) Callback(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	fail := func(status int, msg string) {
		m.setCookie(w, m.flow, "", -1, http.SameSiteLaxMode)
		http.Error(w, msg, status)
	}
	c, err := r.Cookie(m.flow)
	if err != nil {
		fail(http.StatusBadRequest, "ログインの途中の情報がありません。もう一度ログインしてください。")
		return
	}
	sealed, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil {
		fail(http.StatusBadRequest, "ログインの途中の情報が壊れています。もう一度ログインしてください。")
		return
	}
	plain, err := m.seal.open(sealed, []byte(m.flow))
	var ar AuthRequest
	if err != nil || json.Unmarshal(plain, &ar) != nil {
		fail(http.StatusBadRequest, "ログインの途中の情報が壊れています。もう一度ログインしてください。")
		return
	}
	q := r.URL.Query()
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(ar.State)) != 1 {
		fail(http.StatusBadRequest, "ログインの要求が一致しません。もう一度ログインしてください。")
		return
	}
	if q.Get("error") != "" {
		fail(http.StatusUnauthorized, "ログインできませんでした。もう一度お試しください。")
		return
	}
	tok, id, err := m.cfg.Client.Exchange(r.Context(), &ar, q.Get("code"))
	if err != nil {
		fail(http.StatusBadGateway, "ログインを確かめられませんでした。もう一度お試しください。")
		return
	}
	now := m.cfg.Client.now()
	s := &Session{Subject: id.Subject, SID: id.SID, Created: now, Expires: now.Add(m.cfg.Lifetime), AuthTime: id.AuthTime,
		Claims: id.Claims, Tokens: *tok, DPoPKey: ar.DPoPKey}
	if m.cfg.OnLogin != nil {
		if err := m.cfg.OnLogin(r.Context(), s); err != nil {
			_ = m.cfg.Client.Revoke(r.Context(), tok.RefreshToken, "refresh_token")
			fail(http.StatusForbidden, "この画面を使う権限がありません。")
			return
		}
	}
	if old, err := r.Cookie(m.cookie); err == nil && old.Value != "" {
		_ = m.cfg.Store.Delete(r.Context(), keyOf(old.Value)) // 前のセッションは引き継がない
	}
	value := random()
	s.key = keyOf(value)
	if err := m.save(r.Context(), s); err != nil {
		fail(http.StatusInternalServerError, "ログインを保存できませんでした。もう一度お試しください。")
		return
	}
	m.setCookie(w, m.flow, "", -1, http.SameSiteLaxMode)
	m.setCookie(w, m.cookie, value, int(m.cfg.Lifetime/time.Second), m.cfg.SameSite)
	if m.cfg.SameSite == http.SameSiteStrictMode {
		// プロバイダーから続く移動では Strict の Cookie が送られないので、同じオリジンのページから移る
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		esc := html.EscapeString(ar.ReturnTo)
		fmt.Fprintf(w, `<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=%s"><title>ログインしました</title><a href="%s">続ける</a>`, esc, esc)
		return
	}
	http.Redirect(w, r, ar.ReturnTo, http.StatusSeeOther)
}

func keyOf(cookie string) string {
	sum := sha256.Sum256([]byte(cookie))
	return hex.EncodeToString(sum[:])
}

func (m *Manager) record(s *Session) (Record, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return Record{}, err
	}
	return Record{Key: s.key, Subject: s.Subject, SID: s.SID, Expires: s.Expires, Data: m.seal.seal(b, []byte("session:"+s.key))}, nil
}

// save は新しいセッションを置く。
func (m *Manager) save(ctx context.Context, s *Session) error {
	rec, err := m.record(s)
	if err != nil {
		return err
	}
	return m.cfg.Store.Put(ctx, rec)
}

// replace は、まだあるセッションだけを置き換える。読んだ後にログアウトで消えていれば ErrNoSession（消えたものを作り直さない）。
// 必ず見つけられるのは Store が Replacer を満たすときだけ。満たさなければ、読んで書く間に消えたものを作り直すことがある。
func (m *Manager) replace(ctx context.Context, s *Session) error {
	rec, err := m.record(s)
	if err != nil {
		return err
	}
	if r, ok := m.cfg.Store.(Replacer); ok {
		err = r.Replace(ctx, rec)
	} else if _, err = m.cfg.Store.Get(ctx, s.key); err == nil {
		err = m.cfg.Store.Put(ctx, rec)
	}
	if errors.Is(err, ErrNotFound) {
		return ErrNoSession
	}
	return err
}

func (m *Manager) load(ctx context.Context, r *http.Request) (*Session, error) {
	c, err := r.Cookie(m.cookie)
	if err != nil || c.Value == "" {
		return nil, ErrNoSession
	}
	key := keyOf(c.Value)
	rec, err := m.cfg.Store.Get(ctx, key)
	if errors.Is(err, ErrNotFound) {
		return nil, ErrNoSession
	}
	if err != nil {
		return nil, err
	}
	plain, err := m.seal.open(rec.Data, []byte("session:"+key))
	if err != nil {
		return nil, ErrNoSession // 鍵を替えた後の古いセッションなど
	}
	var s Session
	if err := json.Unmarshal(plain, &s); err != nil {
		return nil, ErrNoSession
	}
	s.key = key
	if !m.cfg.Client.now().Before(s.Expires) {
		_ = m.cfg.Store.Delete(ctx, key)
		return nil, ErrNoSession
	}
	return &s, nil
}

// 期限のどれだけ前に取り直すか。
const refreshBefore = 30 * time.Second

// Session は要求のセッションを返す。アクセストークンの期限が近ければ取り直す。無ければ ErrNoSession。
func (m *Manager) Session(r *http.Request) (*Session, error) {
	ctx := r.Context()
	s, err := m.load(ctx, r)
	if err != nil {
		return nil, err
	}
	if m.cfg.Client.now().Add(refreshBefore).Before(s.Tokens.Expiry) {
		return s, nil
	}
	mu := m.lock(s.key)
	mu.Lock()
	defer mu.Unlock()
	// 待っている間に、ほかの要求が取り直したかもしれない
	if s, err = m.load(ctx, r); err != nil {
		return nil, err
	}
	if m.cfg.Client.now().Add(refreshBefore).Before(s.Tokens.Expiry) {
		return s, nil
	}
	if s.Tokens.RefreshToken == "" {
		_ = m.cfg.Store.Delete(ctx, s.key) // 取り直せないので、ログインし直す
		return nil, ErrNoSession
	}
	t, err := m.cfg.Client.Refresh(ctx, &s.Tokens, s.Subject, s.DPoPKey)
	if err != nil {
		var oe *OAuthError
		if errors.As(err, &oe) && oe.Code == "invalid_grant" {
			// 認可が失効した（ログアウト・停止など）。セッションも終わり
			_ = m.cfg.Store.Delete(ctx, s.key)
			return nil, ErrNoSession
		}
		return nil, err
	}
	s.Tokens = *t
	if err := m.replace(ctx, s); err != nil {
		if errors.Is(err, ErrNoSession) && t.RefreshToken != "" {
			// 取り直している間にログアウトした。取り直したトークンも残さない
			_ = m.cfg.Client.Revoke(ctx, t.RefreshToken, "refresh_token")
		}
		return nil, err
	}
	return s, nil
}

// Update はセッションの Data を書き換えて保存する（会社の切り替えなど）。その間にログアウトしていれば ErrNoSession
// （Store が Replacer を満たさないと、書く直前のログアウトを見逃して作り直すことがある）。
func (m *Manager) Update(ctx context.Context, s *Session) error {
	if s.key == "" {
		return errors.New("bff: session was not loaded by this Manager")
	}
	return m.replace(ctx, s)
}

// Authorize は、外への要求 out に、r のセッションのアクセストークン（と DPoP の証明）を付ける。
func (m *Manager) Authorize(r *http.Request, out *http.Request) (*Session, error) {
	s, err := m.Session(r)
	if err != nil {
		return nil, err
	}
	if err := m.cfg.Client.AuthorizeRequest(out, &s.Tokens, s.DPoPKey); err != nil {
		return nil, err
	}
	return s, nil
}

// Do は r のセッションのトークンを付けて out を送る。リソースが DPoP-Nonce を求めたら（use_dpop_nonce）、1 度だけ送り直す。
// 送り直すには out.GetBody が要る（http.NewRequest で bytes.Reader などから作れば付く）。
func (m *Manager) Do(r *http.Request, out *http.Request, hc *http.Client) (*http.Response, error) {
	if hc == nil {
		hc = m.cfg.Client.http()
	}
	s, err := m.Authorize(r, out)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(out)
	if err != nil || resp.StatusCode != http.StatusUnauthorized || s.DPoPKey == nil ||
		!strings.Contains(resp.Header.Get("WWW-Authenticate"), "use_dpop_nonce") || !m.cfg.Client.UpdateNonce(resp) {
		return resp, err
	}
	if out.Body != nil && out.GetBody == nil {
		return resp, nil
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	resp.Body.Close()
	again := out.Clone(out.Context())
	if out.GetBody != nil {
		if again.Body, err = out.GetBody(); err != nil {
			return nil, err
		}
	}
	if err := m.cfg.Client.AuthorizeRequest(again, &s.Tokens, s.DPoPKey); err != nil {
		return nil, err
	}
	return hc.Do(again)
}

// Logout はセッションを終える（POST）。リフレッシュトークンを失効させ（プロバイダーでの認可ごと終わる）、
// セッションと Cookie を消す。プロバイダーでのブラウザのログインは残す。別のオリジンからの要求は断る。
func (m *Manager) Logout(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "POST で呼んでください。", http.StatusMethodNotAllowed)
		return
	}
	if err := http.NewCrossOriginProtection().Check(r); err != nil {
		http.Error(w, "別のサイトからの要求は受け付けません。", http.StatusForbidden)
		return
	}
	s, err := m.load(r.Context(), r)
	m.setCookie(w, m.cookie, "", -1, m.cfg.SameSite)
	if err != nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	tok, hint := s.Tokens.RefreshToken, "refresh_token"
	if tok == "" {
		tok, hint = s.Tokens.AccessToken, "access_token"
	}
	_ = m.cfg.Client.Revoke(r.Context(), tok, hint) // 失効できなくても、こちらのセッションは消す
	_ = m.cfg.Store.Delete(r.Context(), s.key)
	if m.cfg.OnLogout != nil {
		m.cfg.OnLogout(r.Context(), s, "logout")
	}
	w.WriteHeader(http.StatusNoContent)
}

// BackChannelLogout はプロバイダーからの Back-Channel Logout（POST、logout_token）を受け、同じ sid
// （無ければ sub）のセッションを消す。
func (m *Manager) BackChannelLogout(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	bad := func() {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_request"}`)
	}
	if r.Method != http.MethodPost {
		bad()
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	lt, err := m.cfg.Client.VerifyLogoutToken(r.Context(), r.PostFormValue("logout_token"))
	if err != nil {
		bad()
		return
	}
	if !m.firstJTI(lt.JTI) {
		bad() // 同じものの再送（OpenID Connect Back-Channel Logout 2.6）
		return
	}
	if err := m.cfg.Store.DeleteBy(r.Context(), lt.Subject, lt.SID); err != nil {
		m.forgetJTI(lt.JTI)
		http.Error(w, "", http.StatusInternalServerError) // プロバイダーがやり直せるように 5xx
		return
	}
	if m.cfg.OnLogout != nil {
		m.cfg.OnLogout(r.Context(), &Session{Subject: lt.Subject, SID: lt.SID}, "backchannel")
	}
	w.WriteHeader(http.StatusOK)
}

// Require は、セッションの無い要求に 401（{"error":"login_required"}）を返す。画面はこれを受けてログインへ送る。
// 書き込み（GET・HEAD・OPTIONS 以外）は、別のオリジンからなら 403 にする（CSRF の対策）。
func (m *Manager) Require(next http.Handler) http.Handler {
	cop := http.NewCrossOriginProtection()
	return cop.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := m.Session(r); err != nil {
			noStore(w)
			w.Header().Set("Content-Type", "application/json")
			if errors.Is(err, ErrNoSession) {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"error":"login_required"}`)
				return
			}
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, `{"error":"session_unavailable"}`)
			return
		}
		next.ServeHTTP(w, r)
	}))
}

// firstJTI は、jti を初めて受けたなら覚えて true を返す。ログアウトのトークンは 10 分より古ければ断るので、それより長く覚える。
// 覚えるのはこのプロセスだけなので、複数のプロセスでは別のプロセスへの再送を止められない（共有の保存先で jti を覚えるなら、OnLogout ではなく Store の側で行う）。
func (m *Manager) firstJTI(jti string) bool {
	m.jtiMu.Lock()
	defer m.jtiMu.Unlock()
	now := m.cfg.Client.now()
	if m.jtis == nil {
		m.jtis = map[string]time.Time{}
	}
	for k, until := range m.jtis {
		if now.After(until) {
			delete(m.jtis, k)
		}
	}
	if _, seen := m.jtis[jti]; seen {
		return false
	}
	m.jtis[jti] = now.Add(15 * time.Minute)
	return true
}

func (m *Manager) forgetJTI(jti string) {
	m.jtiMu.Lock()
	defer m.jtiMu.Unlock()
	delete(m.jtis, jti)
}
