// Package introspect は、OAuth 2.0 のトークンイントロスペクション（RFC 7662）でアクセストークンを確かめる。
// リソースサーバー（API を持つサービス）が、Bearer で受けたトークンを認可サーバーに問い合わせるのに使う。
//
// 標準の項目だけで確かめるので、iam 以外の認可サーバーでも使える。iam が足す項目（org_id・sid・principal_type・
// act など）は、あれば Token に載せる。
//
// 確かめること:
//   - active が true で、exp が過ぎていない（nbf があれば来ている）
//   - Issuer を設定していれば、iss がそれと同じ（iss が無ければ問わない）
//   - Audience を設定していれば、aud にそれが含まれる
//   - 送信者制約（cnf）の付いたトークンは、呼び出し側が確かめた鍵や証明書（Proof）と合うときだけ受ける
//
// スコープや Org での判定は持たない。呼び出し側が Token を見て決める。認証の強さは MeetsAAL で比べ、足りなければ
// 401 と StepUpChallenge を返すと、画面は強いログインに進める（RFC 9470）。
//
//	c := &introspect.Client{Endpoint: "https://iam.example.com/oauth2/introspect", ClientID: "…", ClientSecret: "…",
//	    Audience: "https://api.example.com"}
//	tok, err := c.Check(ctx, bearer, introspect.Proof{})
//	if errors.Is(err, introspect.ErrInactive) { /* 401 */ } else if err != nil { /* 503 */ }
package introspect

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrInactive は、トークンが使えないこと（失効・期限切れ・別の向け先・鍵が合わないなど）。
// 呼び出し元には 401 を返す。理由は Error の文に入れるが、呼び出し元には見せない。
var ErrInactive = errors.New("introspect: token is not active")

// Client は認可サーバーのイントロスペクションのエンドポイントを、client_secret_basic で呼ぶ。
// 使い始めたら設定の項目を変えない。
type Client struct {
	// Endpoint はイントロスペクションのエンドポイント。空なら Issuer の
	// /.well-known/openid-configuration の introspection_endpoint を引く（https のみ）。
	Endpoint string
	// Issuer は認可サーバーの識別子。空でなければ、応答の iss がこれと違うトークンを受けない。
	Issuer string
	// ClientID と ClientSecret は、このリソースサーバーの認証情報（client_secret_basic）。
	ClientID     string
	ClientSecret string
	// Audience はこのリソースサーバーの識別子（RFC 8707 のリソース）。空でなければ、aud にこれが無いトークンを受けない。
	// 空にすると、ほかの API に向けたトークンも受けてしまう。
	Audience string
	// HTTP は問い合わせに使う。nil なら 5 秒で打ち切るクライアント。
	HTTP *http.Client
	// CacheTTL は答えを覚えておく時間。0 なら覚えない（失効がすぐ効く）。覚えると、失効の反映がこの分だけ遅れる。
	// 覚えるのは、トークンの exp までに限る。
	CacheTTL time.Duration
	// Now は今の時刻。nil なら time.Now。
	Now func() time.Time

	mu       sync.Mutex
	endpoint string
	cache    map[[32]byte]entry
}

type entry struct {
	tok Token
	exp time.Time
}

// 覚えておく答えの数の上限。超えたら全部を捨てる（古い順に捨てる手間より、単純さを取る）。
const maxCache = 10000

// Proof は、呼び出し側が要求から確かめた、トークンの持ち主であることの証し。
// 送信者制約の付いたトークン（cnf）は、これと合うときだけ受ける。
type Proof struct {
	// DPoPJKT は、確かめた DPoP の証明（RFC 9449）の公開鍵の JWK Thumbprint（RFC 7638、base64url）。
	DPoPJKT string
	// CertThumbprint は、TLS のクライアント証明書の SHA-256 の値（RFC 8705 の x5t#S256、base64url）。
	CertThumbprint string
}

// Confirmation はトークンを結び付けた鍵（cnf）。
type Confirmation struct {
	JKT     string `json:"jkt,omitempty"`
	X5TS256 string `json:"x5t#S256,omitempty"`
}

// Token は使えるトークンの中身。
type Token struct {
	Subject   string
	ClientID  string
	Issuer    string
	Audience  []string
	Scopes    []string
	TokenType string
	Expiry    time.Time // 無ければゼロ
	IssuedAt  time.Time // 無ければゼロ

	// 以下は iam が足す項目（RFC 7662 2.2 の拡張）。ほかの認可サーバーでは空のことが多い。
	PrincipalType string          // user か service_account
	OrgID         string          // 主体の Org
	SID           string          // ログインの系列（監査ログの sid）
	AuthTime      time.Time       // 認証した時刻
	AMR           []string        // 認証の方式
	ACR           string          // 認証の強さ（連携先が求めた値のことがあり、大小では比べられない）
	AAL           int             // 認証の強さ（NIST SP 800-63B の AAL。1〜3）。届かないか、答えに無ければ 0。MeetsAAL で比べる
	Act           json.RawMessage // Token Exchange の行為者（RFC 8693）。無ければ nil
	Confirmation  *Confirmation   // 送信者制約。無ければ nil

	// Raw は応答の JSON 全体。ここに無い項目を読むときに使う。
	Raw json.RawMessage

	notBefore time.Time
}

// HasScope は、トークンのスコープに s があるかを返す。
func (t Token) HasScope(s string) bool { return slices.Contains(t.Scopes, s) }

// MeetsAAL は、認証の強さが AAL n 以上かを返す。n が 0 以下なら何も求めない。
// サービスアカウントはログインしないので、強さを問わず true（PrincipalType で分かるときだけ）。
// 強さが答えに無いトークン（iam のフィーチャー acr がオフ、Personal Access Token、ほかの認可サーバー）は、足りないとして扱う。
func (t Token) MeetsAAL(n int) bool {
	return n <= 0 || t.PrincipalType == "service_account" || t.AAL >= n
}

// ACRForAAL は、AAL n を求める acr の値（iam の urn:iam:aal<n>）。認可要求の acr_values に渡す。
func ACRForAAL(n int) string { return "urn:iam:aal" + strconv.Itoa(n) }

// StepUpChallenge は、認証の強さが足りないときに 401 と一緒に返す WWW-Authenticate の値（RFC 9470 3）。
func StepUpChallenge(n int) string {
	return `Bearer error="insufficient_user_authentication", error_description="a stronger authentication is required", acr_values="` +
		ACRForAAL(n) + `"`
}

// Principal は主体の ID。Subject（人かサービスアカウント）が無ければ、クライアント自身（client_credentials）の ID。
func (t Token) Principal() string {
	if t.Subject != "" {
		return t.Subject
	}
	return t.ClientID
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
	return &http.Client{Timeout: 5 * time.Second}
}

// Check はトークンを確かめる。使えないトークンは ErrInactive（で包んだエラー）。それ以外のエラーは、
// 認可サーバーにつながらない・設定の誤りなど、呼び出し元のせいではないもの。
func (c *Client) Check(ctx context.Context, token string, p Proof) (Token, error) {
	if token == "" {
		return Token{}, fmt.Errorf("%w: empty token", ErrInactive)
	}
	key := sha256.Sum256([]byte(token))
	now := c.now()
	tok, ok := c.cached(key, now)
	if !ok {
		raw, err := c.ask(ctx, token)
		if err != nil {
			return Token{}, err
		}
		var reason error
		tok, reason = parse(raw)
		if reason == nil {
			reason = c.validate(tok, now)
		}
		if reason == nil || errors.Is(reason, ErrInactive) {
			c.remember(key, tok, reason, now) // 読めない応答は覚えない（認可サーバーの不調で、使えるトークンを断り続けない）
		}
		if reason != nil {
			return Token{}, reason
		}
	} else if tok.Raw == nil {
		return Token{}, fmt.Errorf("%w: cached", ErrInactive) // 使えないと覚えたトークン
	}
	if err := bound(tok, p); err != nil {
		return Token{}, err
	}
	return tok, nil
}

func (c *Client) cached(key [32]byte, now time.Time) (Token, bool) {
	if c.CacheTTL <= 0 {
		return Token{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.cache[key]
	if !ok || !now.Before(e.exp) {
		return Token{}, false
	}
	return e.tok, true
}

// remember は答えを覚える。使えないトークンは中身の無い Token として覚える（同じトークンで認可サーバーを叩かせない）。
func (c *Client) remember(key [32]byte, tok Token, reason error, now time.Time) {
	if c.CacheTTL <= 0 {
		return
	}
	exp := now.Add(c.CacheTTL)
	if reason != nil {
		if !tok.notBefore.IsZero() && tok.notBefore.After(now) && tok.notBefore.Before(exp) {
			exp = tok.notBefore // 使える時刻になったら聞き直す
		}
		tok = Token{}
	} else if !tok.Expiry.IsZero() && tok.Expiry.Before(exp) {
		exp = tok.Expiry
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cache == nil || len(c.cache) >= maxCache {
		c.cache = map[[32]byte]entry{}
	}
	c.cache[key] = entry{tok, exp}
}

func (c *Client) ask(ctx context.Context, token string) ([]byte, error) {
	ep, err := c.resolve(ctx)
	if err != nil {
		return nil, err
	}
	form := url.Values{"token": {token}, "token_type_hint": {"access_token"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	// RFC 6749 2.3.1：ID と秘密は、フォームの形で符号化してから Basic にする
	req.SetBasicAuth(url.QueryEscape(c.ClientID), url.QueryEscape(c.ClientSecret))
	resp, err := c.http().Do(req)
	if err != nil {
		return nil, fmt.Errorf("introspect: %w", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("introspect: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		// 認可サーバーの不調か、このリソースサーバーの認証情報の誤り。本文は秘密を含みうるので出さない
		return nil, fmt.Errorf("introspect: HTTP %d", resp.StatusCode)
	}
	return b, nil
}

func (c *Client) resolve(ctx context.Context) (string, error) {
	if c.Endpoint != "" {
		return c.Endpoint, nil
	}
	c.mu.Lock()
	ep := c.endpoint
	c.mu.Unlock()
	if ep != "" {
		return ep, nil
	}
	if c.Issuer == "" {
		return "", errors.New("introspect: Endpoint or Issuer is required")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(c.Issuer, "/")+"/.well-known/openid-configuration", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.http().Do(req)
	if err != nil {
		return "", fmt.Errorf("introspect: discovery: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("introspect: discovery: HTTP %d", resp.StatusCode)
	}
	var d struct {
		Issuer        string `json:"issuer"`
		Introspection string `json:"introspection_endpoint"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&d); err != nil {
		return "", fmt.Errorf("introspect: discovery: %w", err)
	}
	if d.Issuer != c.Issuer {
		return "", fmt.Errorf("introspect: discovery: issuer %q does not match %q", d.Issuer, c.Issuer)
	}
	if u, err := url.Parse(d.Introspection); err != nil || u.Scheme != "https" || u.Host == "" {
		return "", errors.New("introspect: discovery: introspection_endpoint must be an https URL")
	}
	c.mu.Lock()
	c.endpoint = d.Introspection
	c.mu.Unlock()
	return d.Introspection, nil
}

type response struct {
	Active        *bool           `json:"active"`
	Scope         string          `json:"scope"`
	ClientID      string          `json:"client_id"`
	TokenType     string          `json:"token_type"`
	Exp           *float64        `json:"exp"`
	Iat           *float64        `json:"iat"`
	Nbf           *float64        `json:"nbf"`
	Sub           string          `json:"sub"`
	Aud           json.RawMessage `json:"aud"`
	Iss           string          `json:"iss"`
	PrincipalType string          `json:"principal_type"`
	OrgID         string          `json:"org_id"`
	SID           string          `json:"sid"`
	AuthTime      *float64        `json:"auth_time"`
	AMR           []string        `json:"amr"`
	ACR           string          `json:"acr"`
	AAL           int             `json:"aal"`
	Act           json.RawMessage `json:"act"`
	Cnf           *Confirmation   `json:"cnf"`
}

func unix(f *float64) time.Time {
	if f == nil {
		return time.Time{}
	}
	return time.Unix(int64(*f), 0)
}

// parse は応答を読む。active が true でなければ ErrInactive。
func parse(raw []byte) (Token, error) {
	var r response
	if err := json.Unmarshal(raw, &r); err != nil {
		return Token{}, fmt.Errorf("introspect: response: %w", err)
	}
	if r.Active == nil || !*r.Active {
		return Token{}, fmt.Errorf("%w: active is not true", ErrInactive)
	}
	aud, err := audiences(r.Aud)
	if err != nil {
		return Token{}, fmt.Errorf("%w: %v", ErrInactive, err)
	}
	t := Token{
		Subject: r.Sub, ClientID: r.ClientID, Issuer: r.Iss, Audience: aud, Scopes: strings.Fields(r.Scope),
		TokenType: r.TokenType, Expiry: unix(r.Exp), IssuedAt: unix(r.Iat),
		PrincipalType: r.PrincipalType, OrgID: r.OrgID, SID: r.SID, AuthTime: unix(r.AuthTime), AMR: r.AMR, ACR: r.ACR, AAL: r.AAL,
		Confirmation: r.Cnf, Raw: json.RawMessage(raw),
	}
	if len(r.Act) > 0 && string(r.Act) != "null" {
		t.Act = r.Act
	}
	if r.Nbf != nil {
		t.notBefore = unix(r.Nbf)
	}
	if t.Principal() == "" {
		return Token{}, fmt.Errorf("%w: neither sub nor client_id", ErrInactive)
	}
	return t, nil
}

// aud は 1 つの文字列か、文字列の配列（RFC 7519 4.1.3）。
func audiences(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}, nil
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err != nil {
		return nil, errors.New("aud is neither a string nor an array of strings")
	}
	return many, nil
}

func (c *Client) validate(t Token, now time.Time) error {
	switch {
	case !t.Expiry.IsZero() && !now.Before(t.Expiry):
		return fmt.Errorf("%w: expired", ErrInactive)
	case !t.notBefore.IsZero() && now.Before(t.notBefore):
		return fmt.Errorf("%w: not yet valid", ErrInactive)
	case c.Issuer != "" && t.Issuer != "" && t.Issuer != c.Issuer:
		return fmt.Errorf("%w: issuer %q", ErrInactive, t.Issuer)
	case c.Audience != "" && !slices.Contains(t.Audience, c.Audience):
		return fmt.Errorf("%w: not for this audience", ErrInactive)
	}
	return nil
}

// bound は、送信者制約の付いたトークンが、要求で示された鍵や証明書と合うかを確かめる。
func bound(t Token, p Proof) error {
	cnf := t.Confirmation
	if cnf == nil {
		return nil
	}
	if cnf.JKT == "" && cnf.X5TS256 == "" {
		// 送信者制約は付いているが、確かめ方を知らない。持ち主か分からないまま、ただの Bearer として通さない
		return fmt.Errorf("%w: unsupported confirmation method", ErrInactive)
	}
	if cnf.JKT != "" && cnf.JKT != p.DPoPJKT {
		return fmt.Errorf("%w: DPoP key does not match", ErrInactive)
	}
	if cnf.X5TS256 != "" && cnf.X5TS256 != p.CertThumbprint {
		return fmt.Errorf("%w: client certificate does not match", ErrInactive)
	}
	return nil
}
