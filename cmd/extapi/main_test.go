package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 認証情報を入れ、ブラウザーの代わりに許可して、呼び、消すまでを通す。
func TestCommand(t *testing.T) {
	var sent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			fmt.Fprint(w, `{"access_token":"tok","token_type":"bearer","expires_in":21600,"refresh_token":"r","company_id":42}`)
			return
		}
		b, _ := io.ReadAll(r.Body)
		sent = r.Method + " " + r.URL.RequestURI() + " " + r.Header.Get("Authorization") + " " + string(b)
		if r.URL.Path == "/api/none" {
			w.WriteHeader(404)
		}
		fmt.Fprint(w, `{"done":true}`)
	}))
	defer srv.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	redirect := "http://" + ln.Addr().String() + "/callback"
	ln.Close()
	dir := t.TempDir()
	def := fmt.Sprintf(`{"books":{"base_url":"%[1]s","auth":{"type":"oauth2","authorize_url":"%[1]s/authorize","token_url":"%[1]s/token","redirect_url":"%[2]s","fields":["company_id"]}}}`, srv.URL, redirect)
	if err := os.WriteFile(filepath.Join(dir, "services.json"), []byte(def), 0o600); err != nil {
		t.Fatal(err)
	}
	do := func(in string, errOut io.Writer, args ...string) (string, error) {
		var out bytes.Buffer
		err := run(t.Context(), append([]string{"-dir", dir}, args...), strings.NewReader(in), &out, errOut)
		return out.String(), err
	}
	if _, err := do("", io.Discard, "login", "books"); err == nil || !strings.Contains(err.Error(), "extapi set books") {
		t.Errorf("login before set: %v", err)
	}
	if _, err := do("id\nsecret\n", io.Discard, "set", "books"); err != nil {
		t.Fatal(err)
	}
	if out, _ := do("", io.Discard, "list"); !strings.Contains(out, "未接続") {
		t.Errorf("list = %q", out)
	}
	r, w := io.Pipe()
	done := make(chan error, 1)
	go func() { _, err := do("", w, "login", "books"); w.Close(); done <- err }()
	b := make([]byte, 4096)
	n, _ := r.Read(b)
	go io.Copy(io.Discard, r)
	lines := strings.Split(strings.TrimSpace(string(b[:n])), "\n")
	u, err := url.Parse(lines[len(lines)-1])
	if err != nil {
		t.Fatal(err)
	}
	for state, want := range map[string]int{"wrong": 404} {
		if resp, err := http.Get(redirect + "?code=c&state=" + state); err != nil || resp.StatusCode != want {
			t.Fatalf("%s: %v, %v", state, resp, err)
		}
	}
	if resp, err := http.Get(redirect + "?code=c&state=" + u.Query().Get("state")); err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v, %v", resp, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if out, _ := do("", io.Discard, "list"); !strings.Contains(out, "接続済み\tcompany_id=42") {
		t.Errorf("list = %q", out)
	}
	out, err := do(`{"company_id":{company_id}}`, io.Discard, "call", "books", "post", "/api/deals?company_id={company_id}", "-d", "@-")
	if want := `POST /api/deals?company_id=42 Bearer tok {"company_id":42}`; err != nil || out != `{"done":true}` || sent != want {
		t.Errorf("call = %q, %v, sent %q", out, err, sent)
	}
	if out, err := do("", io.Discard, "call", "books", "GET", "/api/none"); err != errStatus || out == "" {
		t.Errorf("404 = %q, %v", out, err)
	}
	if _, err := do("", io.Discard, "logout", "-all", "books"); err != nil {
		t.Fatal(err)
	}
	if _, err := do("", io.Discard, "call", "books", "GET", "/api/x"); err == nil || !strings.Contains(err.Error(), "まだつないでいません") {
		t.Errorf("after logout: %v", err)
	}
}
