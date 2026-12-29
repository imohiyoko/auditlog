package extapi

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var (
	// ErrNotConnected は、まだつないでいないこと（認証情報を入れていないか、許可の手続きをしていない）。
	ErrNotConnected = errors.New("extapi: not connected")
	// ErrReconnect は、相手がリフレッシュトークンを受け付けないこと。人がもう一度許可するまで使えない。
	ErrReconnect = errors.New("extapi: the connection has expired; connect again")
	// ErrOutside は、要求の宛先が Service.BaseURL の下でないこと。
	ErrOutside = errors.New("extapi: the URL is outside the service")
)

// App は、相手に登録したアプリの認証情報。
type App struct {
	ClientID     string `json:"client_id,omitempty"`
	ClientSecret string `json:"client_secret,omitempty"`
	// Key は API キー（AuthKey のとき）。
	Key string `json:"key,omitempty"`
}

// Config は New の設定。
type Config struct {
	Service Service
	// Account は、同じ接続先への接続を見分ける名前。製品では顧客の Org の ID、自社用では口座や部署の名前など。
	Account string
	// Store と Key は、認証情報の保存先と、封をする 32 バイトの鍵。製品と自社用で必ず別のものにする。
	Store Store
	Key   []byte
	// App を渡すと、保存した認証情報の代わりに使う。1つのアプリをすべての Account で使うとき（製品が顧客につなぐときなど）に渡す。
	App App
	// HTTP は使う http.Client。nil なら期限 30 秒のもの。BaseURL を利用者が決められるなら netguard.Client を渡す。
	// どれを渡しても、転送は追わない（認証情報を別の宛先に送らないため）。
	HTTP *http.Client
	// OnCall は、送るたびに呼ばれる。記録に使う。
	OnCall func(context.Context, Call)
	// Now は時刻（テスト用）。
	Now func() time.Time
}

// Call は送った要求1つの結果。クエリと本文は、個人情報や秘密が入りうるので載せない。
type Call struct {
	Service, Account string
	Method, Path     string
	Status           int // 応答が無ければ 0
	Duration         time.Duration
	Err              error
}

// Client は1つの接続を通して API を呼ぶ。並行に使える。同じ接続を、複数のプロセスから使ってもよい（Store が順番を守るため）。
type Client struct {
	cfg  Config
	http http.Client
	seal sealer
}

// New は Client を作る。相手にはまだつながない。
func New(cfg Config) (*Client, error) {
	if err := cfg.Service.check(); err != nil {
		return nil, err
	}
	if cfg.Account == "" || cfg.Store == nil {
		return nil, errors.New("extapi: Account and Store are required")
	}
	s, err := newSealer(cfg.Key)
	if err != nil {
		return nil, err
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	c := &Client{cfg: cfg, seal: s, http: http.Client{Timeout: 30 * time.Second}}
	if cfg.HTTP != nil {
		c.http = *cfg.HTTP
	}
	c.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c, nil
}

// NewRequest は、BaseURL の下の path（クエリを含めてよい）への要求を作る。
func (c *Client) NewRequest(ctx context.Context, method, path string, body io.Reader) (*http.Request, error) {
	if !strings.HasPrefix(path, "/") {
		return nil, errors.New("extapi: the path must start with /")
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.cfg.Service.BaseURL, "/")+path, body)
	if err != nil {
		return nil, err
	}
	return req, c.cfg.Service.within(req.URL)
}

const (
	maxRetries = 2
	// maxWait より長く待つよう言われたら、待たずに応答を返す。
	maxWait = 30 * time.Second
)

// Do は認証情報を付けて要求を送る。成否によらず応答をそのまま返すので、StatusCode は呼び出し側で確かめる。
//
// 送り直すのは、本文の無い GET と HEAD だけ。401 ならトークンを取り直して1回、429 と 503 なら言われた時間を待って2回まで。
// 書き込みは、相手で二重に行われうるので送り直さない（401 なら、次の要求のためにトークンだけを取り直しておく）。
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	resp, err := c.do(ctx, req)
	if err != nil && req.Body != nil {
		_ = req.Body.Close() // 送る前に断ったときも、http.Client と同じく閉じる
	}
	return resp, err
}

func (c *Client) do(ctx context.Context, req *http.Request) (*http.Response, error) {
	if err := c.cfg.Service.within(req.URL); err != nil {
		return nil, err
	}
	again := (req.Method == "" || req.Method == http.MethodGet || req.Method == http.MethodHead) && (req.Body == nil || req.Body == http.NoBody)
	header, prefix := "Authorization", "Bearer "
	if a := c.cfg.Service.Auth; a.Type == AuthKey {
		if a.Header != "" {
			header, prefix = a.Header, ""
		}
		if a.Prefix != "" {
			prefix = a.Prefix
		}
	}
	refreshed := false
	for retries := 0; ; {
		secret, err := c.secret(ctx, "")
		if err != nil {
			return nil, err
		}
		r := req.Clone(ctx)
		r.Host = "" // 宛先は URL だけで決める
		r.Header.Set(header, prefix+secret)
		if r.Header.Get("User-Agent") == "" {
			r.Header.Set("User-Agent", "extapi/1")
		}
		resp, err := c.send(r)
		if err != nil {
			return nil, err
		}
		var wait time.Duration
		switch {
		case resp.StatusCode == http.StatusUnauthorized && c.cfg.Service.Auth.Type != AuthKey && !refreshed:
			refreshed = true
			if _, err := c.secret(ctx, secret); err != nil || !again {
				return resp, nil
			}
		case (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable) && again && retries < maxRetries:
			if wait = c.retryAfter(resp, retries); wait > maxWait {
				return resp, nil
			}
			retries++
		default:
			return resp, nil
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)) // 接続を使い回す
		_ = resp.Body.Close()
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
}

// callError は OnCall に渡すエラー。元のエラーの文には、クエリの付いた URL が入りうる（url.Error、読めない Location など）ので、
// URL を含まないと分かっている種類の文だけを出し、ほかは種類の名前だけにする。errors.Is・errors.As は元のエラーで効く。
type callError struct{ err error }

func (e callError) Unwrap() error { return e.err }

func (e callError) Error() string {
	for _, known := range []error{context.Canceled, context.DeadlineExceeded, io.ErrUnexpectedEOF, io.EOF} {
		if errors.Is(e.err, known) {
			return known.Error()
		}
	}
	if x, ok := errors.AsType[*net.OpError](e.err); ok {
		return x.Error()
	}
	if x, ok := errors.AsType[*tls.CertificateVerificationError](e.err); ok {
		return x.Error()
	}
	cause := e.err
	for {
		ue, ok := errors.AsType[*url.Error](cause)
		if !ok {
			return fmt.Sprintf("request failed (%T)", cause)
		}
		cause = ue.Err
	}
}

func (c *Client) send(r *http.Request) (*http.Response, error) {
	start := time.Now()
	resp, err := c.http.Do(r)
	if c.cfg.OnCall != nil {
		var cause error
		if err != nil {
			cause = callError{err}
		}
		v := Call{Service: c.cfg.Service.Name, Account: c.cfg.Account, Method: r.Method, Path: r.URL.Path, Duration: time.Since(start), Err: cause}
		if resp != nil {
			v.Status = resp.StatusCode
		}
		c.cfg.OnCall(r.Context(), v)
	}
	return resp, err
}

// retryAfter は、待つ時間。相手が言わなければ 1 秒、2 秒。
func (c *Client) retryAfter(resp *http.Response, retries int) time.Duration {
	v := resp.Header.Get("Retry-After")
	if n, err := strconv.Atoi(v); err == nil && n >= 0 {
		return time.Duration(min(n, 1<<30)) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return max(t.Sub(c.cfg.Now()), 0)
	}
	return time.Second << retries
}

// ---- 接続の状態 ----

// Info は接続の状態。秘密は含まない。
type Info struct {
	// HasApp は、アプリの認証情報（か API キー）があるか。
	HasApp bool
	// Connected は、呼べる状態か。相手の側で取り消されたことは、呼ぶまで分からない。
	Connected bool
	// Expires は、いまのアクセストークンの期限。過ぎても取り直せるので、接続の期限ではない。分からなければ 0。
	Expires time.Time
	Fields  map[string]string
}

// Info は接続の状態を返す。相手にはつながない。
func (c *Client) Info(ctx context.Context) (Info, error) {
	r, err := c.load(ctx)
	if err != nil {
		return Info{}, err
	}
	app := c.app(r)
	if c.cfg.Service.Auth.Type == AuthKey {
		return Info{HasApp: app.Key != "", Connected: app.Key != ""}, nil
	}
	v := Info{HasApp: app.ClientID != ""}
	v.Connected = v.HasApp && (r.Token != nil || c.cfg.Service.Auth.Type == AuthClientCredentials)
	if r.Token != nil {
		v.Expires, v.Fields = r.Token.Expires, r.Token.Fields
	}
	return v, nil
}

// SetApp は、アプリの認証情報か API キーを保存する。別のアプリに替えたら、前のアプリで得たトークンは消す。
func (c *Client) SetApp(ctx context.Context, app App) error {
	if c.cfg.Service.Auth.Type == AuthKey {
		if app = (App{Key: app.Key}); app.Key == "" {
			return errors.New("extapi: Key is required")
		}
	} else if app = (App{ClientID: app.ClientID, ClientSecret: app.ClientSecret}); app.ClientID == "" {
		return errors.New("extapi: ClientID is required")
	}
	if strings.ContainsFunc(app.ClientID+app.ClientSecret+app.Key, func(r rune) bool { return r < ' ' || r > '~' }) {
		return errors.New("extapi: the credentials contain an invalid character")
	}
	return c.update(ctx, func(r *record) error {
		if r.App.ClientID != app.ClientID {
			r.Token = nil
		}
		r.App = app
		return nil
	})
}

// Disconnect はトークンを消す。アプリの認証情報は残る。相手の側の許可は残るので、要らなければ相手の画面でも外す。
func (c *Client) Disconnect(ctx context.Context) error {
	return c.update(ctx, func(r *record) error { r.Token = nil; return nil })
}

// Forget は、アプリの認証情報も含めて、この接続のすべてを消す。
func (c *Client) Forget(ctx context.Context) error {
	return c.cfg.Store.Update(ctx, c.key(), func([]byte) ([]byte, error) { return nil, nil })
}

func (c *Client) app(r record) App {
	if c.cfg.App != (App{}) {
		return c.cfg.App
	}
	return r.App
}

func (c *Client) errorf(format string, args ...any) error {
	return fmt.Errorf("extapi: %s: %w", c.cfg.Service.Name, fmt.Errorf(format, args...))
}
