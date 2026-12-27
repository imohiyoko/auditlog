// Package bff は、ブラウザの画面のログインを、サーバーの側で OpenID Connect のクライアントとして行う部品
// （IETF「OAuth 2.0 for Browser-Based Applications」の Backend For Frontend の形）。
//
// トークンはサーバーだけが持ち、ブラウザには推測できないセッションの Cookie だけを渡す。使うのは標準の手順だけで、
// iam 以外の OpenID Provider でも動く。
//
//   - 認可コードフロー + PKCE（S256）、state、nonce（OpenID Connect Core、RFC 7636）
//   - 機密クライアントの認証（client_secret_basic）
//   - Resource Indicators（RFC 8707）、max_age と acr_values（直近の認証、RFC 9470）
//   - Pushed Authorization Requests（RFC 9126。プロバイダーが対応していれば使える）
//   - DPoP（RFC 9449）でトークンを鍵に結び付ける。DPoP-Nonce にも応じる
//   - トークンの失効（RFC 7009）、Back-Channel Logout（OpenID Connect Back-Channel Logout 1.0）
//
// このファイルはプロバイダーとのやりとり（Client）を持つ。画面のセッションと HTTP の道は session.go。
package bff

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// Client は 1 つの OpenID Provider に対する、1 つの機密クライアント。使い始めたら設定の項目を変えない。
type Client struct {
	// Issuer はプロバイダーの識別子。/.well-known/openid-configuration を読む。
	Issuer       string
	ClientID     string
	ClientSecret string
	// RedirectURL はプロバイダーに登録した戻り先。
	RedirectURL string
	// Scopes は要求するスコープ。openid は無くても付ける。
	Scopes []string
	// Resource はトークンを向けるリソース（RFC 8707）。空なら付けない。
	Resource string
	// DPoP が true なら、トークンを DPoP の鍵に結び付ける（認可の要求に dpop_jkt、交換と更新に DPoP の証明を付ける）。
	DPoP bool
	// SigningAlgs は ID トークンの署名の方式として受けるもの。空なら、プロバイダーが示す方式のうち、
	// このパッケージが確かめられるもの（RS*・PS*・ES*・EdDSA）。
	SigningAlgs []string
	// HTTP はプロバイダーへの要求に使う。nil なら 10 秒で打ち切るクライアント。
	HTTP *http.Client
	// Now は今の時刻。nil なら time.Now。
	Now func() time.Time

	mu   sync.Mutex // ディスカバリーの読み込みを 1 つずつにする
	meta *Metadata
	keys *keySet

	nonceMu sync.Mutex
	nonces  map[string]string // DPoP-Nonce。サーバー（origin）ごとに最後に受けた値
}

// Metadata はプロバイダーのディスカバリーの答え（OpenID Connect Discovery 1.0、RFC 8414）のうち、使うもの。
type Metadata struct {
	Issuer                       string   `json:"issuer"`
	AuthorizationEndpoint        string   `json:"authorization_endpoint"`
	TokenEndpoint                string   `json:"token_endpoint"`
	JWKSURI                      string   `json:"jwks_uri"`
	RevocationEndpoint           string   `json:"revocation_endpoint"`
	EndSessionEndpoint           string   `json:"end_session_endpoint"`
	PushedAuthorizationEndpoint  string   `json:"pushed_authorization_request_endpoint"`
	RequirePushedAuthorization   bool     `json:"require_pushed_authorization_requests"`
	IDTokenSigningAlgs           []string `json:"id_token_signing_alg_values_supported"`
	BackchannelLogoutSupported   bool     `json:"backchannel_logout_supported"`
	BackchannelLogoutSessionSupp bool     `json:"backchannel_logout_session_supported"`
	DPoPSigningAlgs              []string `json:"dpop_signing_alg_values_supported"`
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 10 * time.Second}
}

// Discover はディスカバリーを読む。読めたら覚えて、以後は同じ答えを返す。失敗は覚えず、次に呼んだときに読み直す
// （プロバイダーが落ちていても、戻れば再起動なしでログインできる）。
func (c *Client) Discover(ctx context.Context) (*Metadata, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.meta != nil {
		return c.meta, nil
	}
	m, err := c.discover(ctx)
	if err != nil {
		return nil, err
	}
	c.meta = m
	return m, nil
}

func (c *Client) discover(ctx context.Context) (*Metadata, error) {
	if c.Issuer == "" || c.ClientID == "" || c.RedirectURL == "" {
		return nil, errors.New("bff: Issuer, ClientID and RedirectURL are required")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(c.Issuer, "/")+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.http().Do(req)
	if err != nil {
		return nil, fmt.Errorf("bff: discovery: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("bff: discovery: HTTP %d", resp.StatusCode)
	}
	var m Metadata
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&m); err != nil {
		return nil, fmt.Errorf("bff: discovery: %w", err)
	}
	if m.Issuer != c.Issuer {
		return nil, fmt.Errorf("bff: discovery: issuer %q does not match %q", m.Issuer, c.Issuer)
	}
	for name, e := range map[string]string{"authorization_endpoint": m.AuthorizationEndpoint, "token_endpoint": m.TokenEndpoint, "jwks_uri": m.JWKSURI} {
		if !secureURL(e) {
			return nil, fmt.Errorf("bff: discovery: %s must be an https URL (http is allowed only for localhost)", name)
		}
	}
	for name, e := range map[string]string{"revocation_endpoint": m.RevocationEndpoint, "pushed_authorization_request_endpoint": m.PushedAuthorizationEndpoint} {
		if e != "" && !secureURL(e) {
			return nil, fmt.Errorf("bff: discovery: %s must be an https URL (http is allowed only for localhost)", name)
		}
	}
	c.keys = &keySet{url: m.JWKSURI, http: c.http}
	return &m, nil
}

// secureURL は https の URL か、開発用の localhost への http の URL かを返す。
func secureURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return false
	}
	return u.Scheme == "https" || (u.Scheme == "http" && loopback(u.Hostname()))
}

// loopback は、手元の機械だけに届くホスト名かを返す（開発用に http を許す）。
func loopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// AuthRequest は、ログインの往復の間に覚えておくもの。ブラウザに預けるときは封をする（session.go）。
type AuthRequest struct {
	State    string `json:"state"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
	// MaxAge は要求した max_age（秒）。0 なら要求していない。ID トークンの auth_time と比べる。
	MaxAge int64 `json:"max_age,omitempty"`
	// DPoPKey は DPoP の鍵（PKCS #8）。DPoP を使わなければ空。
	DPoPKey []byte `json:"dpop_key,omitempty"`
	// ReturnTo はログインの後に戻る、同じオリジンのパス。
	ReturnTo string `json:"return_to,omitempty"`
}

// AuthOptions は、1 回のログインの要求に足すもの。
type AuthOptions struct {
	// MaxAge は直近の認証を求める秒数（max_age）。0 なら付けない。
	MaxAge int64
	// ACRValues は求める認証の強さ（acr_values）。
	ACRValues []string
	// Prompt は prompt（login・none など）。
	Prompt string
	// Extra はほかのパラメーター（iam の org など）。標準の項目は上書きできない。
	Extra url.Values
}

// AuthURL は、ブラウザを送る認可の要求の URL と、戻ってきたときに確かめるための AuthRequest を返す。
// プロバイダーが PAR を求めていれば PAR で送る。
func (c *Client) AuthURL(ctx context.Context, o AuthOptions) (string, *AuthRequest, error) {
	m, err := c.Discover(ctx)
	if err != nil {
		return "", nil, err
	}
	ar := &AuthRequest{State: random(), Nonce: random(), Verifier: random(), MaxAge: o.MaxAge}
	scopes := c.Scopes
	if !slices.Contains(scopes, "openid") {
		scopes = append([]string{"openid"}, scopes...)
	}
	q := url.Values{}
	for k, v := range o.Extra {
		q[k] = slices.Clone(v)
	}
	q.Set("response_type", "code")
	q.Set("client_id", c.ClientID)
	q.Set("redirect_uri", c.RedirectURL)
	q.Set("scope", strings.Join(scopes, " "))
	q.Set("state", ar.State)
	q.Set("nonce", ar.Nonce)
	q.Set("code_challenge", sha256b64(ar.Verifier))
	q.Set("code_challenge_method", "S256")
	for _, k := range []string{"resource", "max_age", "acr_values", "prompt", "dpop_jkt", "request", "request_uri", "response_mode"} {
		q.Del(k)
	}
	if c.Resource != "" {
		q.Set("resource", c.Resource)
	}
	if o.MaxAge > 0 {
		q.Set("max_age", fmt.Sprint(o.MaxAge))
	}
	if len(o.ACRValues) > 0 {
		q.Set("acr_values", strings.Join(o.ACRValues, " "))
	}
	if o.Prompt != "" {
		q.Set("prompt", o.Prompt)
	}
	if c.DPoP {
		k, err := NewDPoPKey()
		if err != nil {
			return "", nil, err
		}
		if ar.DPoPKey, err = k.MarshalBinary(); err != nil {
			return "", nil, err
		}
		q.Set("dpop_jkt", k.Thumbprint())
	}
	if m.PushedAuthorizationEndpoint != "" && m.RequirePushedAuthorization {
		uri, err := c.push(ctx, m, q)
		if err != nil {
			return "", nil, err
		}
		q = url.Values{"client_id": {c.ClientID}, "request_uri": {uri}}
	}
	sep := "?"
	if strings.Contains(m.AuthorizationEndpoint, "?") {
		sep = "&"
	}
	return m.AuthorizationEndpoint + sep + q.Encode(), ar, nil
}

// push は PAR（RFC 9126）で要求を送り、request_uri を受ける。
func (c *Client) push(ctx context.Context, m *Metadata, q url.Values) (string, error) {
	var out struct {
		RequestURI string `json:"request_uri"`
	}
	if err := c.post(ctx, m.PushedAuthorizationEndpoint, q, nil, &out, http.StatusCreated); err != nil {
		return "", fmt.Errorf("bff: PAR: %w", err)
	}
	if out.RequestURI == "" {
		return "", errors.New("bff: PAR: no request_uri")
	}
	return out.RequestURI, nil
}

// Tokens はトークンのエンドポイントの答え。
type Tokens struct {
	AccessToken  string    `json:"access_token"`
	TokenType    string    `json:"token_type"` // Bearer か DPoP
	RefreshToken string    `json:"refresh_token,omitempty"`
	IDToken      string    `json:"id_token,omitempty"`
	Expiry       time.Time `json:"expiry"`
	Scope        string    `json:"scope,omitempty"`
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	ExpiresIn    int64  `json:"expires_in"`
	Scope        string `json:"scope"`
}

// OAuthError はプロバイダーが返した OAuth のエラー（RFC 6749 5.2）。
type OAuthError struct {
	Status      int
	Code        string `json:"error"`
	Description string `json:"error_description"`
}

func (e *OAuthError) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("HTTP %d", e.Status)
	}
	return fmt.Sprintf("HTTP %d: %s", e.Status, e.Code)
}

// Exchange は戻ってきた code をトークンに換え、ID トークンを確かめる。
func (c *Client) Exchange(ctx context.Context, ar *AuthRequest, code string) (*Tokens, *IDToken, error) {
	if code == "" {
		return nil, nil, errors.New("bff: no code")
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {c.RedirectURL}, "code_verifier": {ar.Verifier}}
	if c.Resource != "" {
		form.Set("resource", c.Resource)
	}
	t, err := c.token(ctx, form, ar.DPoPKey)
	if err != nil {
		return nil, nil, err
	}
	if t.IDToken == "" {
		return nil, nil, errors.New("bff: no ID token")
	}
	id, err := c.VerifyIDToken(ctx, t.IDToken, ar.Nonce, ar.MaxAge)
	if err != nil {
		return nil, nil, err
	}
	return t, id, nil
}

// Refresh はリフレッシュトークンで取り直す。新しいリフレッシュトークンが来なければ、前のものを残す。
// 新しい ID トークンが来れば確かめ、主体が変わっていればエラーにする。
func (c *Client) Refresh(ctx context.Context, prev *Tokens, subject string, dpopKey []byte) (*Tokens, error) {
	if prev.RefreshToken == "" {
		return nil, errors.New("bff: no refresh token")
	}
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {prev.RefreshToken}}
	if c.Resource != "" {
		form.Set("resource", c.Resource)
	}
	t, err := c.token(ctx, form, dpopKey)
	if err != nil {
		return nil, err
	}
	if t.RefreshToken == "" {
		t.RefreshToken = prev.RefreshToken
	}
	if t.IDToken != "" {
		// 更新の ID トークンの nonce は問わない（OpenID Connect Core 12.2）
		id, err := c.verifyIDToken(ctx, t.IDToken, "", 0, true)
		if err != nil {
			return nil, err
		}
		if id.Subject != subject {
			return nil, errors.New("bff: refreshed ID token has a different subject")
		}
	} else {
		t.IDToken = prev.IDToken
	}
	return t, nil
}

func (c *Client) token(ctx context.Context, form url.Values, dpopKey []byte) (*Tokens, error) {
	m, err := c.Discover(ctx)
	if err != nil {
		return nil, err
	}
	var key *DPoPKey
	if len(dpopKey) > 0 {
		key = &DPoPKey{}
		if err := key.UnmarshalBinary(dpopKey); err != nil {
			return nil, err
		}
	}
	var r tokenResponse
	if err := c.post(ctx, m.TokenEndpoint, form, key, &r, http.StatusOK); err != nil {
		return nil, fmt.Errorf("bff: token: %w", err)
	}
	if r.AccessToken == "" {
		return nil, errors.New("bff: token: no access_token")
	}
	want := "bearer"
	if key != nil {
		want = "dpop" // 鍵に結び付かずに出たトークンは受けない（RFC 9449 5）
	}
	if !strings.EqualFold(r.TokenType, want) {
		return nil, fmt.Errorf("bff: token: token_type %q, want %q", r.TokenType, want)
	}
	exp := time.Duration(r.ExpiresIn) * time.Second
	if exp <= 0 {
		exp = 5 * time.Minute // 期限を言わないプロバイダーには、短めに見積もる
	}
	return &Tokens{AccessToken: r.AccessToken, TokenType: r.TokenType, RefreshToken: r.RefreshToken, IDToken: r.IDToken,
		Expiry: c.now().Add(exp), Scope: r.Scope}, nil
}

// Revoke はトークンを失効させる（RFC 7009）。プロバイダーが失効のエンドポイントを持たなければ何もしない。
// hint は "refresh_token" か "access_token"。
func (c *Client) Revoke(ctx context.Context, token, hint string) error {
	m, err := c.Discover(ctx)
	if err != nil {
		return err
	}
	if m.RevocationEndpoint == "" || token == "" {
		return nil
	}
	form := url.Values{"token": {token}}
	if hint != "" {
		form.Set("token_type_hint", hint)
	}
	if err := c.post(ctx, m.RevocationEndpoint, form, nil, nil, http.StatusOK); err != nil {
		return fmt.Errorf("bff: revoke: %w", err)
	}
	return nil
}

// post はクライアントを認証してフォームを送る。DPoP の鍵があれば証明を付け、use_dpop_nonce なら 1 度だけやり直す。
func (c *Client) post(ctx context.Context, endpoint string, form url.Values, key *DPoPKey, out any, okStatus int) error {
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")
		// RFC 6749 2.3.1：ID と秘密は、フォームの形で符号化してから Basic にする
		req.SetBasicAuth(url.QueryEscape(c.ClientID), url.QueryEscape(c.ClientSecret))
		if key != nil {
			proof, err := key.Proof(http.MethodPost, endpoint, "", c.nonce(endpoint), c.now())
			if err != nil {
				return err
			}
			req.Header.Set("DPoP", proof)
		}
		resp, err := c.http().Do(req)
		if err != nil {
			return err
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if err != nil {
			return err
		}
		if n := resp.Header.Get("DPoP-Nonce"); n != "" {
			c.setNonce(endpoint, n)
		}
		if resp.StatusCode == okStatus || (okStatus == http.StatusCreated && resp.StatusCode == http.StatusOK) {
			if out == nil {
				return nil
			}
			return json.Unmarshal(b, out)
		}
		e := &OAuthError{Status: resp.StatusCode}
		_ = json.Unmarshal(b, e)
		if e.Code == "use_dpop_nonce" && key != nil && attempt == 0 && resp.Header.Get("DPoP-Nonce") != "" {
			continue
		}
		return e
	}
}

func origin(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return s
	}
	return u.Scheme + "://" + u.Host
}

func (c *Client) nonce(target string) string {
	c.nonceMu.Lock()
	defer c.nonceMu.Unlock()
	return c.nonces[origin(target)]
}

func (c *Client) setNonce(target, n string) {
	c.nonceMu.Lock()
	defer c.nonceMu.Unlock()
	if c.nonces == nil {
		c.nonces = map[string]string{}
	}
	c.nonces[origin(target)] = n
}

// AuthorizeRequest は、リソースへの要求 req にアクセストークンを付ける。DPoP のトークンなら、その鍵の証明も付ける。
// リソースが DPoP-Nonce を求めたら（401 と use_dpop_nonce）、UpdateNonce を呼んでから送り直す。
func (c *Client) AuthorizeRequest(req *http.Request, t *Tokens, dpopKey []byte) error {
	if !strings.EqualFold(t.TokenType, "dpop") {
		req.Header.Set("Authorization", "Bearer "+t.AccessToken)
		return nil
	}
	key := &DPoPKey{}
	if err := key.UnmarshalBinary(dpopKey); err != nil {
		return err
	}
	proof, err := key.Proof(req.Method, req.URL.String(), t.AccessToken, c.nonce(req.URL.String()), c.now())
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "DPoP "+t.AccessToken)
	req.Header.Set("DPoP", proof)
	return nil
}

// UpdateNonce は、リソースの答えの DPoP-Nonce を覚える。覚えたら true（送り直す価値がある）。
func (c *Client) UpdateNonce(resp *http.Response) bool {
	n := resp.Header.Get("DPoP-Nonce")
	if n == "" || resp.Request == nil {
		return false
	}
	c.setNonce(resp.Request.URL.String(), n)
	return true
}
