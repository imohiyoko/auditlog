package bff

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// 時計のずれとして許す幅。
const leeway = time.Minute

// IDToken は確かめた ID トークンの中身。
type IDToken struct {
	Issuer   string
	Subject  string
	Audience []string
	Expiry   time.Time
	IssuedAt time.Time
	AuthTime time.Time // 無ければゼロ
	SID      string    // ログインの系列（Back-Channel Logout で同じ sid のセッションを消す）
	ACR      string
	AMR      []string
	// Claims は中身の JSON 全体（email など、ここに無い項目を読む）。
	Claims json.RawMessage
}

type idClaims struct {
	Iss      string   `json:"iss"`
	Sub      string   `json:"sub"`
	Aud      audience `json:"aud"`
	Azp      string   `json:"azp"`
	Exp      *float64 `json:"exp"`
	Iat      *float64 `json:"iat"`
	AuthTime *float64 `json:"auth_time"`
	Nonce    string   `json:"nonce"`
	SID      string   `json:"sid"`
	ACR      string   `json:"acr"`
	AMR      []string `json:"amr"`
}

func sec(f *float64) time.Time {
	if f == nil {
		return time.Time{}
	}
	return time.Unix(int64(*f), 0)
}

func (c *Client) allowedAlgs(m *Metadata) []string {
	if len(c.SigningAlgs) > 0 {
		return c.SigningAlgs
	}
	if len(m.IDTokenSigningAlgs) > 0 {
		return m.IDTokenSigningAlgs
	}
	return []string{"RS256"} // 何も示さないプロバイダーの既定（OpenID Connect Discovery 3）
}

// VerifyIDToken は ID トークンを確かめる（OpenID Connect Core 3.1.3.7）。nonce は認可の要求で送った値、
// maxAge は要求した max_age（秒。0 なら問わない）。
func (c *Client) VerifyIDToken(ctx context.Context, raw, nonce string, maxAge int64) (*IDToken, error) {
	return c.verifyIDToken(ctx, raw, nonce, maxAge, false)
}

func (c *Client) verifyIDToken(ctx context.Context, raw, nonce string, maxAge int64, refresh bool) (*IDToken, error) {
	m, err := c.Discover(ctx)
	if err != nil {
		return nil, err
	}
	payload, err := verifyJWT(ctx, c.keys, raw, c.allowedAlgs(m), "")
	if err != nil {
		return nil, fmt.Errorf("bff: ID token: %w", err)
	}
	var cl idClaims
	if err := json.Unmarshal(payload, &cl); err != nil {
		return nil, fmt.Errorf("bff: ID token: %w", err)
	}
	now := c.now()
	bad := func(why string) (*IDToken, error) { return nil, errors.New("bff: ID token: " + why) }
	switch {
	case cl.Iss != c.Issuer:
		return bad("iss does not match")
	case cl.Sub == "":
		return bad("no sub")
	case !slices.Contains(cl.Aud, c.ClientID):
		return bad("aud does not include the client")
	case len(cl.Aud) > 1 && cl.Azp != c.ClientID, cl.Azp != "" && cl.Azp != c.ClientID:
		return bad("azp is not the client")
	case cl.Exp == nil || !now.Before(sec(cl.Exp).Add(leeway)):
		return bad("expired")
	case cl.Iat == nil || sec(cl.Iat).After(now.Add(leeway)):
		return bad("issued in the future")
	case !refresh && cl.Nonce != nonce:
		return bad("nonce does not match")
	}
	if maxAge > 0 {
		if cl.AuthTime == nil {
			return bad("no auth_time for max_age")
		}
		if now.Sub(sec(cl.AuthTime)) > time.Duration(maxAge)*time.Second+leeway {
			return bad("auth_time is older than max_age")
		}
	}
	return &IDToken{Issuer: cl.Iss, Subject: cl.Sub, Audience: cl.Aud, Expiry: sec(cl.Exp), IssuedAt: sec(cl.Iat),
		AuthTime: sec(cl.AuthTime), SID: cl.SID, ACR: cl.ACR, AMR: cl.AMR, Claims: json.RawMessage(payload)}, nil
}

// LogoutToken は確かめた Logout Token の中身。Subject と SID のどちらか（か両方）がある。
type LogoutToken struct {
	Subject string
	SID     string
	// JTI はトークンの ID。同じ JTI を 2 度受けたら捨てる（呼び出し側が覚える）。
	JTI      string
	IssuedAt time.Time
}

const logoutEvent = "http://schemas.openid.net/event/backchannel-logout"

// VerifyLogoutToken は Back-Channel Logout の Logout Token を確かめる（Back-Channel Logout 1.0 の 2.6）。
func (c *Client) VerifyLogoutToken(ctx context.Context, raw string) (*LogoutToken, error) {
	m, err := c.Discover(ctx)
	if err != nil {
		return nil, err
	}
	// typ は logout+jwt を求める仕様の版と、求めない版がある。付いていれば logout+jwt に限る
	h, _, _, _, err := parseJWS(raw)
	if err != nil {
		return nil, fmt.Errorf("bff: logout token: %w", err)
	}
	typ := ""
	if h.Typ != "" {
		typ = "logout+jwt"
	}
	payload, err := verifyJWT(ctx, c.keys, raw, c.allowedAlgs(m), typ)
	if err != nil {
		return nil, fmt.Errorf("bff: logout token: %w", err)
	}
	var cl struct {
		idClaims
		JTI    string                     `json:"jti"`
		Events map[string]json.RawMessage `json:"events"`
		Nonce  *string                    `json:"nonce"`
	}
	if err := json.Unmarshal(payload, &cl); err != nil {
		return nil, fmt.Errorf("bff: logout token: %w", err)
	}
	now := c.now()
	bad := func(why string) (*LogoutToken, error) { return nil, errors.New("bff: logout token: " + why) }
	_, hasEvent := cl.Events[logoutEvent]
	switch {
	case cl.Iss != c.Issuer:
		return bad("iss does not match")
	case !slices.Contains(cl.Aud, c.ClientID):
		return bad("aud does not include the client")
	case cl.Iat == nil || sec(cl.Iat).After(now.Add(leeway)):
		return bad("issued in the future")
	case cl.Iat != nil && now.Sub(sec(cl.Iat)) > 10*time.Minute:
		return bad("too old") // 古いものの再送を受けない
	case cl.Exp != nil && !now.Before(sec(cl.Exp).Add(leeway)):
		return bad("expired")
	case cl.JTI == "":
		return bad("no jti")
	case !hasEvent:
		return bad("no back-channel logout event")
	case cl.Nonce != nil:
		return bad("has a nonce") // ID トークンを Logout Token として使わせない
	case cl.Sub == "" && cl.SID == "":
		return bad("neither sub nor sid")
	}
	return &LogoutToken{Subject: cl.Sub, SID: cl.SID, JTI: cl.JTI, IssuedAt: sec(cl.Iat)}, nil
}
