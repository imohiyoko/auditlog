package ssf_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/imohiyoko/imohiyoko-go/audit"
	"github.com/imohiyoko/imohiyoko-go/ssf"
	"github.com/imohiyoko/imohiyoko-go/usage/baseline"
)

func claimsOf(t *testing.T, set string) map[string]any {
	t.Helper()
	p := strings.Split(set, ".")
	b, err := base64.RawURLEncoding.DecodeString(p[1])
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// Notifier は署名した SET を受け手に送り、送れなければ時間を置いて送り直す。受け手が受けない（400）SET は捨てる。
func TestNotifier(t *testing.T) {
	signer, err := ssf.LoadOrCreateSigner(filepath.Join(t.TempDir(), "k.pem"))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var got []string
	status := http.StatusServiceUnavailable
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer push" || r.Header.Get("Content-Type") != "application/secevent+jwt" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		got = append(got, string(b))
		w.WriteHeader(status)
	}))
	defer srv.Close()
	now := time.Unix(1_800_000_000, 0)
	n := &ssf.Notifier{Signer: signer, Issuer: "https://suite.example", Receiver: ssf.Receiver{URL: srv.URL, PushToken: "push", Audience: "iam"},
		Clock: func() time.Time { return now }, Logger: slog.New(slog.DiscardHandler)}
	ctx := context.Background()
	if err := n.Enqueue(ctx, ssf.RiskChange{Issuer: "https://iam.example", Subject: "usr_1", Event: map[string]any{"current_level": "MEDIUM"}}); err != nil {
		t.Fatal(err)
	}
	if err := n.Enqueue(ctx, ssf.RiskChange{Issuer: "https://iam.example"}); err != nil || n.Pending() != 1 {
		t.Fatalf("no subject must be skipped: %v %d", err, n.Pending())
	}
	n.DeliverDue(ctx) // 503：送り直す
	if len(got) != 1 || n.Pending() != 1 {
		t.Fatalf("first try: %d sent, %d pending", len(got), n.Pending())
	}
	n.DeliverDue(ctx) // まだ時間が来ていない
	if len(got) != 1 {
		t.Fatalf("retried too early: %d", len(got))
	}
	now = now.Add(ssf.Backoff(0))
	status = http.StatusAccepted
	n.DeliverDue(ctx)
	if len(got) != 2 || n.Pending() != 0 {
		t.Fatalf("retry: %d sent, %d pending", len(got), n.Pending())
	}
	c := claimsOf(t, got[1])
	sub := c["sub_id"].(map[string]any)
	if c["iss"] != "https://suite.example" || c["aud"] != "iam" || sub["format"] != "iss_sub" || sub["sub"] != "usr_1" ||
		c["events"].(map[string]any)[ssf.EventRiskLevelChange] == nil {
		t.Fatalf("claims = %v", c)
	}
	// 受け手が受けない SET は送り直さない
	status = http.StatusBadRequest
	_ = n.Enqueue(ctx, ssf.RiskChange{Issuer: "https://iam.example", Subject: "usr_2", Event: map[string]any{}})
	n.DeliverDue(ctx)
	if n.Pending() != 0 {
		t.Fatalf("rejected SET kept: %d", n.Pending())
	}
	// 上限を超えたら古いものから捨てる
	n.Max = 2
	for range 3 {
		_ = n.Enqueue(ctx, ssf.RiskChange{Issuer: "https://iam.example", Subject: "usr_3", Event: map[string]any{}})
	}
	if n.Pending() != 2 {
		t.Fatalf("max: %d", n.Pending())
	}
	// 受け手が確かめる公開鍵と設定
	w := httptest.NewRecorder()
	n.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/.well-known/ssf-configuration", nil))
	if !strings.Contains(w.Body.String(), `"jwks_uri":"https://suite.example/.well-known/jwks.json"`) {
		t.Fatalf("configuration: %s", w.Body)
	}
	w = httptest.NewRecorder()
	n.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/.well-known/jwks.json", nil))
	if !strings.Contains(w.Body.String(), signer.KID) {
		t.Fatalf("jwks: %s", w.Body)
	}
}

// RiskNotifier は IAM の人の強さが変わったときだけ送り、上げたときは対象に足す。
func TestRiskNotifier(t *testing.T) {
	var sent []ssf.RiskChange
	var adds []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		adds = append(adds, string(b))
	}))
	defer srv.Close()
	adder := &ssf.SubjectAdder{Issuer: srv.URL, StreamID: "st", Client: srv.Client()}
	notify := ssf.RiskNotifier("https://iam.example", func(_ context.Context, c ssf.RiskChange) error { sent = append(sent, c); return nil }, adder)
	ctx := context.Background()
	user := audit.Actor{Type: audit.ActorUser, ID: "usr_1"}
	for _, f := range []baseline.Finding{
		{Actor: user, Level: baseline.Medium, Previous: baseline.Low},
		{Actor: user, Level: baseline.Medium, Previous: baseline.Medium},                                              // 変わらない
		{Actor: audit.Actor{Type: audit.ActorServiceAccount, ID: "sa"}, Level: baseline.High, Previous: baseline.Low}, // 人ではない
		{Actor: user, Level: baseline.Low, Previous: baseline.Medium},                                                 // 下げた：足さない
	} {
		if err := notify(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	if len(sent) != 2 || sent[0].Subject != "usr_1" || sent[0].Issuer != "https://iam.example" || sent[0].Event["current_level"] != "MEDIUM" {
		t.Fatalf("sent = %+v", sent)
	}
	if len(adds) != 1 {
		t.Fatalf("adds = %v", adds)
	}
}

// Answers は本人の答えだけを検知に入れる。
func TestAnswers(t *testing.T) {
	d, err := baseline.New(&baseline.MemoryStore{}, make([]byte, 32), baseline.Config{})
	if err != nil {
		t.Fatal(err)
	}
	var wrote int
	apply := ssf.Answers(d, func(context.Context, baseline.Finding) error { wrote++; return nil })
	ctx := context.Background()
	for _, s := range []ssf.RiskSignal{
		{Subject: "usr_1", Level: "LOW", Reason: "user_confirmed", Initiator: "policy"}, // 本人の答えではない
		{Subject: "usr_1", Level: "LOW", Reason: "user_confirmed", Initiator: "user"},   // 保留が無いので何も書かない
		{Subject: "usr_1", Level: "HIGH", Reason: "user_denied", Initiator: "user"},
	} {
		if err := apply(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	if wrote != 0 {
		t.Fatalf("wrote %d", wrote)
	}
}
