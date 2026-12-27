package extapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// token は保存するトークン。
type token struct {
	Access  string `json:"access"`
	Refresh string `json:"refresh,omitempty"`
	// Expires は期限、RefreshAt は取り直し始める時刻。相手が期限を言わなければ 0 で、401 になるまで使う。
	Expires   time.Time         `json:"expires,omitzero"`
	RefreshAt time.Time         `json:"refresh_at,omitzero"`
	Fields    map[string]string `json:"fields,omitempty"`
}

// tokenTimeout は、トークンの取得と保存の全体の期限。
const tokenTimeout = 40 * time.Second

// secret は、要求に付ける値（アクセストークンか API キー）を返す。rejected が空でなければ、相手に断られたそのトークンを使わない。
func (c *Client) secret(ctx context.Context, rejected string) (string, error) {
	r, err := c.load(ctx)
	if err != nil {
		return "", err
	}
	if c.cfg.Service.Auth.Type == AuthKey {
		if k := c.app(r).Key; k != "" {
			return k, nil
		}
		return "", c.errorf("%w", ErrNotConnected)
	}
	fresh := func(t *token) bool {
		return t != nil && t.Access != rejected && (t.RefreshAt.IsZero() || c.cfg.Now().Before(t.RefreshAt))
	}
	if fresh(r.Token) {
		return r.Token.Access, nil
	}
	// リフレッシュトークンは一度しか使えないことが多い（freee など）。取り直してから保存するまでの間に呼び出し元が諦めても、
	// 新しいトークンを失わないように、最後まで続ける。
	type result struct {
		access string
		err    error
	}
	done := make(chan result, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), tokenTimeout)
		defer cancel()
		var access string
		err := c.update(ctx, func(r *record) error {
			if fresh(r.Token) { // 待っている間に、ほかの呼び出しが取り直した
				access = r.Token.Access
				return errKeep
			}
			t, err := c.renew(ctx, c.app(*r), r.Token)
			if err != nil {
				// 期限の内なら、今のトークンで続ける
				if old := r.Token; old != nil && old.Access != rejected && c.cfg.Now().Before(old.Expires) {
					access = old.Access
					return errKeep
				}
				return err
			}
			r.Token, access = t, t.Access
			return nil
		})
		done <- result{access, err}
	}()
	select {
	case v := <-done:
		return v.access, v.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (c *Client) renew(ctx context.Context, app App, old *token) (*token, error) {
	a := c.cfg.Service.Auth
	if app.ClientID == "" {
		return nil, c.errorf("%w", ErrNotConnected)
	}
	if a.Type == AuthClientCredentials {
		form := url.Values{"grant_type": {"client_credentials"}}
		if len(a.Scopes) > 0 {
			form.Set("scope", strings.Join(a.Scopes, " "))
		}
		for k, v := range a.Params {
			form.Set(k, v)
		}
		return c.fetch(ctx, app, form)
	}
	if old == nil {
		return nil, c.errorf("%w", ErrNotConnected)
	}
	if old.Refresh == "" {
		return nil, c.errorf("%w", ErrReconnect)
	}
	t, err := c.fetch(ctx, app, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {old.Refresh}})
	var e *TokenError
	if errors.As(err, &e) && (e.Code == "invalid_grant" || e.Status == http.StatusUnauthorized && e.Code != "invalid_client") {
		return nil, fmt.Errorf("%w (%w)", ErrReconnect, err)
	}
	if err != nil {
		return nil, err
	}
	if t.Refresh == "" { // 入れ替えない相手
		t.Refresh = old.Refresh
	}
	for k, v := range old.Fields { // 取り直しの応答に無い項目は、前のものを残す
		if _, ok := t.Fields[k]; !ok {
			t.Fields[k] = v
		}
	}
	return t, nil
}

// Login は、許可の手続きの途中の値。URL を開かせ、戻ってくるまで State と Verifier を取っておく（ブラウザーに見せない）。
type Login struct {
	URL      string
	State    string
	Verifier string
}

// Begin は許可の手続きを始める。
func (c *Client) Begin(ctx context.Context) (Login, error) {
	a := c.cfg.Service.Auth
	if a.Type != AuthOAuth2 {
		return Login{}, c.errorf("auth.type %s needs no login", a.Type)
	}
	r, err := c.load(ctx)
	if err != nil {
		return Login{}, err
	}
	app := c.app(r)
	if app.ClientID == "" {
		return Login{}, c.errorf("%w", ErrNotConnected)
	}
	l := Login{State: random(), Verifier: random()}
	sum := sha256.Sum256([]byte(l.Verifier))
	u, err := url.Parse(a.AuthorizeURL)
	if err != nil {
		return Login{}, err
	}
	q := u.Query()
	for k, v := range a.Params {
		q.Set(k, v)
	}
	q.Set("response_type", "code")
	q.Set("client_id", app.ClientID)
	q.Set("redirect_uri", a.RedirectURL)
	q.Set("state", l.State)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(sum[:]))
	q.Set("code_challenge_method", "S256")
	if len(a.Scopes) > 0 {
		q.Set("scope", strings.Join(a.Scopes, " "))
	}
	u.RawQuery = q.Encode()
	l.URL = u.String()
	return l, nil
}

// Finish は、戻ってきた state と code でトークンを取り、保存する。
func (c *Client) Finish(ctx context.Context, l Login, state, code string) error {
	if l.State == "" || subtle.ConstantTimeCompare([]byte(l.State), []byte(state)) != 1 {
		return c.errorf("the state does not match")
	}
	if code == "" {
		return c.errorf("the code is missing")
	}
	return c.update(ctx, func(r *record) error {
		t, err := c.fetch(ctx, c.app(*r), url.Values{"grant_type": {"authorization_code"}, "code": {code},
			"redirect_uri": {c.cfg.Service.Auth.RedirectURL}, "code_verifier": {l.Verifier}})
		if err != nil {
			return err
		}
		r.Token = t
		return nil
	})
}

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// TokenError は、相手がトークンを出さなかったこと。秘密は入らない。
type TokenError struct {
	Status      int
	Code        string // RFC 6749 の error。無ければ空
	Description string
}

func (e *TokenError) Error() string {
	return strings.TrimSpace(fmt.Sprintf("the token endpoint returned %d %s %s", e.Status, e.Code, e.Description))
}

// fetch はトークンの口を1回だけ呼ぶ。
func (c *Client) fetch(ctx context.Context, app App, form url.Values) (*token, error) {
	a := c.cfg.Service.Auth
	if a.SecretIn != "basic" {
		form.Set("client_id", app.ClientID)
		if app.ClientSecret != "" {
			form.Set("client_secret", app.ClientSecret)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "extapi/1")
	if a.SecretIn == "basic" {
		req.SetBasicAuth(url.QueryEscape(app.ClientID), url.QueryEscape(app.ClientSecret))
	}
	start := c.cfg.Now()
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, c.errorf("token: %w", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, c.errorf("token: %w", err)
	}
	var m map[string]json.RawMessage
	jerr := json.Unmarshal(b, &m)
	access := scalar(m["access_token"])
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated || access == "" {
		if jerr == nil || resp.StatusCode != http.StatusOK {
			return nil, c.errorf("%w", &TokenError{Status: resp.StatusCode, Code: scalar(m["error"]), Description: scalar(m["error_description"])})
		}
		// 応答にはトークンが入りうるので、中身を誤りに載せない
		return nil, c.errorf("the token response is not valid JSON")
	}
	if v := scalar(m["token_type"]); v != "" && !strings.EqualFold(v, "bearer") {
		return nil, c.errorf("unsupported token_type %q", v)
	}
	t := &token{Access: access, Refresh: scalar(m["refresh_token"]), Fields: map[string]string{}}
	if n, err := strconv.ParseInt(scalar(m["expires_in"]), 10, 64); err == nil && n > 0 {
		life := time.Duration(min(n, 10*365*24*3600)) * time.Second
		t.Expires = start.Add(life)
		t.RefreshAt = t.Expires.Add(-min(time.Minute, life/5))
	}
	for _, k := range a.Fields {
		if v := scalar(m[k]); v != "" {
			t.Fields[k] = v
		}
	}
	return t, nil
}

// scalar は、JSON の文字列か数を文字列にする。ほかは空。
func scalar(b json.RawMessage) string {
	var s string
	if json.Unmarshal(b, &s) == nil {
		return s
	}
	var n json.Number
	if json.Unmarshal(b, &n) == nil {
		return n.String()
	}
	return ""
}
