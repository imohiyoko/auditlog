package ssf

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// subjectTimeout は対象の追加（トークンの取得を含む）の 1 回の通信の期限。
const subjectTimeout = 10 * time.Second

// SubjectAdder は IAM の SSF のストリームに、答えを受けたい人を対象（iss_sub）として足す（SSF 1.0 の subjects:add。
// mdm の ADR 0021）。IAM のストリームは対象を足すまで何も送らない（default_subjects NONE）。足した対象は覚え、同じ人を何度も足さない。
type SubjectAdder struct {
	Issuer   string
	StreamID string
	// Client は IAM を呼ぶ HTTP クライアント。ClientID が空なら、トークンはこのクライアントが付ける。
	Client *http.Client
	// ClientID・ClientSecret があれば、client credentials（client_secret_basic）で IAM のトークン（resource は <issuer>/ssf、
	// スコープ ssf）を取り、Bearer で付ける。期限の 30 秒前まで使い回す。
	ClientID     string
	ClientSecret string

	mu      sync.Mutex
	added   map[string]bool
	token   string
	expires time.Time
}

// NewSubjectAdder は client credentials でトークンを取る SubjectAdder を作る。通信は 10 秒で諦め、リダイレクトは追わない
// （転送先に Bearer や秘密を渡さないため）。
func NewSubjectAdder(issuer, streamID, clientID, clientSecret string) *SubjectAdder {
	c := &http.Client{Timeout: subjectTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &SubjectAdder{Issuer: issuer, StreamID: streamID, Client: c, ClientID: clientID, ClientSecret: clientSecret}
}

func (a *SubjectAdder) client() *http.Client {
	if a.Client != nil {
		return a.Client
	}
	return http.DefaultClient
}

// Add は sub を対象に足す。もう足していれば何もしない。
func (a *SubjectAdder) Add(ctx context.Context, sub string) error {
	a.mu.Lock()
	done := a.added[sub]
	a.mu.Unlock()
	if done {
		return nil
	}
	b, _ := json.Marshal(map[string]any{"stream_id": a.StreamID, "subject": map[string]string{"format": "iss_sub", "iss": a.Issuer, "sub": sub}})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.Issuer+"/ssf/subjects:add", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if a.ClientID != "" {
		tok, err := a.accessToken(ctx)
		if err != nil {
			return fmt.Errorf("ssf: subjects:add: token: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := a.client().Do(req)
	if err != nil {
		return fmt.Errorf("ssf: subjects:add: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode == http.StatusUnauthorized {
		a.mu.Lock()
		a.token = "" // 取り消されたかもしれない。次は取り直す
		a.mu.Unlock()
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("ssf: subjects:add: status %d", resp.StatusCode)
	}
	a.mu.Lock()
	if a.added == nil {
		a.added = map[string]bool{}
	}
	a.added[sub] = true
	a.mu.Unlock()
	return nil
}

// accessToken は IAM のトークンを返す。期限が近ければ取り直す。
func (a *SubjectAdder) accessToken(ctx context.Context) (string, error) {
	a.mu.Lock()
	if a.token != "" && time.Now().Before(a.expires) {
		t := a.token
		a.mu.Unlock()
		return t, nil
	}
	a.mu.Unlock()
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {"ssf"}, "resource": {a.Issuer + "/ssf"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.Issuer+"/oauth2/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	// RFC 6749 2.3.1：client_secret_basic の ID と秘密は form の形で符号化してから Basic にする。
	req.SetBasicAuth(url.QueryEscape(a.ClientID), url.QueryEscape(a.ClientSecret))
	resp, err := a.client().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var body struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
		Error       string `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&body); err != nil && resp.StatusCode/100 == 2 {
		return "", err
	}
	if resp.StatusCode/100 != 2 || body.AccessToken == "" {
		return "", fmt.Errorf("status %d %s", resp.StatusCode, body.Error)
	}
	if !strings.EqualFold(body.TokenType, "bearer") {
		return "", errors.New("token_type is not Bearer")
	}
	life := time.Duration(body.ExpiresIn) * time.Second
	if body.ExpiresIn <= 0 {
		life = 5 * time.Minute
	}
	a.mu.Lock()
	a.token, a.expires = body.AccessToken, time.Now().Add(life-30*time.Second)
	a.mu.Unlock()
	return body.AccessToken, nil
}
