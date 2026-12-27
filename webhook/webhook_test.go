package webhook

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func load[T any](t *testing.T, name string) []T {
	t.Helper()
	b, err := os.ReadFile("../spec/webhook/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var cases []T
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	return cases
}

func result(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrExpired):
		return "expired"
	case errors.Is(err, ErrInvalid):
		return "invalid"
	}
	return err.Error()
}

func at(sec int64) Options { return Options{Now: func() time.Time { return time.Unix(sec, 0) }} }

// 言語によらない仕様のテスト例（spec/webhook/v1.json）を通す。
func TestVerifyV1Spec(t *testing.T) {
	for _, c := range load[struct {
		Name    string   `json:"name"`
		Secrets []string `json:"secrets"`
		Header  string   `json:"header"`
		Body    string   `json:"body"`
		Now     int64    `json:"now"`
		Want    string   `json:"want"`
	}](t, "v1.json") {
		var secrets [][]byte
		for _, s := range c.Secrets {
			secrets = append(secrets, []byte(s))
		}
		if got := result(VerifyV1(c.Header, []byte(c.Body), secrets, at(c.Now))); got != c.Want {
			t.Errorf("%s: got %s, want %s", c.Name, got, c.Want)
		}
	}
}

// 言語によらない仕様のテスト例（spec/webhook/standard.json）を通す。
func TestVerifyStandardSpec(t *testing.T) {
	for _, c := range load[struct {
		Name    string            `json:"name"`
		Secrets []string          `json:"secrets"`
		Headers map[string]string `json:"headers"`
		Body    string            `json:"body"`
		Now     int64             `json:"now"`
		Want    string            `json:"want"`
	}](t, "standard.json") {
		var secrets [][]byte
		for _, s := range c.Secrets {
			b, err := ParseSecret(s)
			if err != nil {
				t.Fatalf("%s: %v", c.Name, err)
			}
			secrets = append(secrets, b)
		}
		h := http.Header{}
		for k, v := range c.Headers {
			h.Set(k, v)
		}
		id, err := Verify(h, []byte(c.Body), secrets, at(c.Now))
		if got := result(err); got != c.Want {
			t.Errorf("%s: got %s, want %s", c.Name, got, c.Want)
		}
		if err == nil && id != c.Headers[HeaderID] {
			t.Errorf("%s: id = %q", c.Name, id)
		}
	}
}

func TestRoundTrip(t *testing.T) {
	now := time.Unix(1767225600, 0)
	body := []byte(`{"id":"evt_1"}`)

	key := []byte("secret")
	if err := VerifyV1(SignV1(key, now, body), body, [][]byte{key}, at(now.Unix())); err != nil {
		t.Errorf("v1: %v", err)
	}

	s := NewSecret()
	if !strings.HasPrefix(s, "whsec_") {
		t.Fatalf("NewSecret = %q", s)
	}
	sk, err := ParseSecret(s)
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	Sign(h, sk, "msg_1", now, body)
	if id, err := Verify(h, body, [][]byte{sk}, at(now.Unix())); err != nil || id != "msg_1" {
		t.Errorf("standard: %q %v", id, err)
	}
	if NewSecret() == s {
		t.Error("NewSecret が同じ値を返した")
	}
}

func TestTolerance(t *testing.T) {
	now := time.Unix(1767225600, 0)
	body := []byte("x")
	key := []byte("k")
	sig := SignV1(key, now, body)
	o := Options{Tolerance: time.Minute, Now: func() time.Time { return now.Add(61 * time.Second) }}
	if err := VerifyV1(sig, body, [][]byte{key}, o); !errors.Is(err, ErrExpired) {
		t.Errorf("1 分の幅で 61 秒後: %v", err)
	}
	// 署名が合わないときは、時刻が外れていても ErrInvalid（時刻の幅を教えない）
	if err := VerifyV1(sig, body, [][]byte{[]byte("other")}, o); !errors.Is(err, ErrInvalid) {
		t.Errorf("鍵が違って時刻も外れる: %v", err)
	}
}

func TestParseSecret(t *testing.T) {
	for _, s := range []string{"whsec_", "whsec_!!!", "whsec_c2hvcnQ=" /* short */} {
		if _, err := ParseSecret(s); err == nil {
			t.Errorf("ParseSecret(%q) を受け付けた", s)
		}
	}
}

func FuzzVerifyV1(f *testing.F) {
	f.Add("t=1,v1=00", []byte("x"))
	f.Fuzz(func(t *testing.T, header string, body []byte) {
		_ = VerifyV1(header, body, [][]byte{[]byte("k")}, Options{})
	})
}
