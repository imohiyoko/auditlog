// Package extapi は、外部の SaaS などの API を呼び出す共通の口。
//
// 認証（OAuth 2.0・API キー）、トークンの保存と取り直し、宛先の限定、やり直しを引き受ける。どの相手につなぐかは
// Service（接続先の定義）で渡し、このパッケージは特定の SaaS を知らない。
//
// 製品が顧客のために使う接続と、自社の業務で使う接続は、Service の一覧・Store・Key を別々に用意して分ける。封をした
// 認証情報は Key が違えば開けないので、片方の保存先が混ざっても、もう片方からは使えない。
package extapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// 認証の種類。
const (
	// AuthOAuth2 は、人が一度だけ許可する認可コードの流れ（PKCE 付き）。
	AuthOAuth2 = "oauth2"
	// AuthClientCredentials は、人が関わらない client credentials の流れ。
	AuthClientCredentials = "client_credentials"
	// AuthKey は、決まった API キーをヘッダーに付ける。
	AuthKey = "key"
)

// Service は接続先の定義。秘密は入れない（App に入れる）ので、設定ファイルとして置ける。
type Service struct {
	// Name は接続先の名前（英小文字・数字・_・-）。設定ファイルでは一覧の鍵がこれになる。
	Name string `json:"-"`
	// BaseURL は API の URL。認証情報は、この下への要求にだけ付ける。
	BaseURL string `json:"base_url"`
	Auth    Auth   `json:"auth"`
}

// Auth は認証のしかた。
type Auth struct {
	// Type は AuthOAuth2・AuthClientCredentials・AuthKey。
	Type string `json:"type"`

	AuthorizeURL string   `json:"authorize_url,omitempty"` // oauth2 だけ
	TokenURL     string   `json:"token_url,omitempty"`     // oauth2 と client_credentials
	RedirectURL  string   `json:"redirect_url,omitempty"`  // oauth2 だけ。相手に登録したものと同じ
	Scopes       []string `json:"scopes,omitempty"`
	// Params は、認可の要求（client_credentials ではトークンの要求）に足す項目。
	Params map[string]string `json:"params,omitempty"`
	// SecretIn は client_secret の渡し方。form（既定）か basic。
	SecretIn string `json:"secret_in,omitempty"`
	// Fields は、トークンの応答から一緒に取っておく項目（freee の company_id など）。Info.Fields で読める。
	Fields []string `json:"fields,omitempty"`

	// Header と Prefix は、API キーを付けるヘッダーと、キーの前に置く文字。既定は Authorization と "Bearer "。
	// Header だけを変えたときの Prefix の既定は空。
	Header string `json:"header,omitempty"`
	Prefix string `json:"prefix,omitempty"`
}

// ParseServices は、名前から Service を引く JSON の設定を読む。知らない項目と、使えない定義は誤りにする。
func ParseServices(r io.Reader) (map[string]Service, error) {
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	var out map[string]Service
	if err := d.Decode(&out); err != nil {
		return nil, fmt.Errorf("extapi: services: %w", err)
	}
	for name, s := range out {
		s.Name = name
		if err := s.check(); err != nil {
			return nil, err
		}
		out[name] = s
	}
	return out, nil
}

var (
	nameRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	headerRE = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	// reserved は、足す項目で上書きさせないもの。
	reserved = []string{"response_type", "grant_type", "client_id", "client_secret", "redirect_uri", "scope", "state", "code", "code_challenge", "code_challenge_method"}
)

func (s Service) check() error {
	if !nameRE.MatchString(s.Name) {
		return fmt.Errorf("extapi: %q is not a valid service name", s.Name)
	}
	bad := func(format string, args ...any) error {
		return fmt.Errorf("extapi: %s: %s", s.Name, fmt.Sprintf(format, args...))
	}
	need := map[string]string{"base_url": s.BaseURL}
	switch s.Auth.Type {
	case AuthOAuth2:
		need["auth.authorize_url"], need["auth.token_url"] = s.Auth.AuthorizeURL, s.Auth.TokenURL
		if s.Auth.RedirectURL == "" {
			return bad("auth.redirect_url is required")
		}
	case AuthClientCredentials:
		need["auth.token_url"] = s.Auth.TokenURL
	case AuthKey:
		if s.Auth.Header != "" && !headerRE.MatchString(s.Auth.Header) {
			return bad("auth.header is not a header name")
		}
	default:
		return bad("unknown auth.type %q", s.Auth.Type)
	}
	for field, v := range need {
		if err := secureURL(v); err != nil {
			return bad("%s %v", field, err)
		}
	}
	if u, _ := url.Parse(s.BaseURL); u.RawQuery != "" {
		return bad("base_url must not have a query")
	}
	if !slices.Contains([]string{"", "form", "basic"}, s.Auth.SecretIn) {
		return bad("auth.secret_in must be form or basic")
	}
	for k := range s.Auth.Params {
		if slices.Contains(reserved, k) {
			return bad("auth.params must not set %s", k)
		}
	}
	return nil
}

// secureURL は、https の URL か、手元の機械への http の URL（開発用）かを確かめる。
func secureURL(v string) error {
	u, err := url.Parse(v)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("must be an absolute URL")
	}
	if u.Scheme == "https" || u.Scheme == "http" && loopback(u.Hostname()) {
		return nil
	}
	return errors.New("must be https (http is allowed only for localhost)")
}

func loopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

// within は、要求の宛先が BaseURL の下かを確かめる。外なら認証情報を付けずに断る。
func (s Service) within(u *url.URL) error {
	base, err := url.Parse(s.BaseURL)
	if err != nil {
		return err
	}
	root := strings.TrimRight(base.Path, "/")
	switch {
	case u.Scheme != base.Scheme || !strings.EqualFold(u.Hostname(), base.Hostname()) || port(u) != port(base) || u.User != nil:
	case u.Path != root && !strings.HasPrefix(u.Path, root+"/"):
	// 復号したパスで見るので、%2e%2e で上に抜けるものも断る
	case slices.Contains(strings.Split(strings.ReplaceAll(u.Path, `\`, "/"), "/"), ".."):
	default:
		return nil
	}
	return fmt.Errorf("%w: %s", ErrOutside, s.Name)
}

func port(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	return map[string]string{"https": "443", "http": "80"}[u.Scheme]
}
