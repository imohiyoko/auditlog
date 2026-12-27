package netguard

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
)

// 言語によらない仕様のテスト例（spec/netguard）を通す。
func TestSpec(t *testing.T) {
	b, err := os.ReadFile("../spec/netguard/addresses.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name   string `json:"name"`
		Addr   string `json:"addr"`
		Public bool   `json:"public"`
	}
	if err := json.Unmarshal(b, &cases); err != nil || len(cases) == 0 {
		t.Fatalf("%d cases, %v", len(cases), err)
	}
	for _, c := range cases {
		a, err := netip.ParseAddr(c.Addr)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if got := PublicAddr(a); got != c.Public {
			t.Errorf("%s (%s): PublicAddr = %v, want %v", c.Name, c.Addr, got, c.Public)
		}
	}
}

func TestPublicAddrInvalid(t *testing.T) {
	if PublicAddr(netip.Addr{}) {
		t.Error("the zero Addr is public")
	}
}

func TestControl(t *testing.T) {
	for addr, wantErr := range map[string]bool{
		"93.184.216.34:443":  false,
		"[2606:4700::1]:443": false,
		"127.0.0.1:80":       true,
		"[::1]:80":           true,
		"169.254.169.254:80": true,
		"not-an-address:80":  true,
		"[fe80::1%eth0]:443": true,
	} {
		err := Control("tcp", addr, nil)
		if (err != nil) != wantErr {
			t.Errorf("Control(%q) = %v, want error %v", addr, err, wantErr)
		}
		if err != nil && !errors.Is(err, ErrNotPublic) {
			t.Errorf("Control(%q) = %v, not ErrNotPublic", addr, err)
		}
	}
}

// ループバックのサーバーへは、名前で指定しても IP で指定しても届かない。
func TestClientRefusesLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("the request reached a loopback server")
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	c := Client(Options{})
	for _, u := range []string{srv.URL, "http://localhost:" + port} {
		resp, err := c.Get(u)
		if err == nil {
			resp.Body.Close()
			t.Fatalf("GET %s succeeded", u)
		}
		if !errors.Is(err, ErrNotPublic) {
			t.Errorf("GET %s: %v, not ErrNotPublic", u, err)
		}
	}
}

func TestClientDoesNotFollowRedirects(t *testing.T) {
	c := Client(Options{})
	if c.CheckRedirect == nil || c.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Error("the client follows redirects")
	}
	tr, ok := c.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatal("the transport uses a proxy")
	}
	// 応答ヘッダーの期限は、使う側の Client の期限に任せる
	if tr.ResponseHeaderTimeout != 0 {
		t.Errorf("ResponseHeaderTimeout = %v", tr.ResponseHeaderTimeout)
	}
}
