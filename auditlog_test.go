package auditlog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

var alice = Subject{Actor: Actor{Type: ActorUser, ID: "usr_1"}, OrgID: "org_1", SID: "ses_1", Act: &Act{Sub: "cli_web", Act: &Act{Sub: "cli_app"}}}

func recorder(t *testing.T, s Sink) *Recorder {
	t.Helper()
	r, err := New("sales", s)
	if err != nil {
		t.Fatal(err)
	}
	r.now = func() time.Time { return time.Date(2026, 12, 27, 16, 0, 0, 0, time.FixedZone("JST", 9*3600)) }
	return r
}

// 項目の名前は契約。iam の監査ログと同じ名前（v・id・time・type・result・actor・org_id・sid・details）を変えない。
func TestJSONContract(t *testing.T) {
	var buf bytes.Buffer
	ctx := WithTraceID(WithSubject(context.Background(), alice), "0af7651916cd43dd8448eb211c80319c")
	err := recorder(t, NewWriter(&buf)).Record(ctx, Event{ID: "evt_1", Type: "sales.deals.update", Result: Failure,
		Resource: &Resource{Type: "deal", ID: "dea_1"}, Reasons: []string{"scope_missing"}, Details: map[string]any{"stage": "won"}})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"v":1,"id":"evt_1","time":"2026-12-27T07:00:00Z","service":"sales","type":"sales.deals.update","result":"failure",` +
		`"actor":{"type":"user","id":"usr_1"},"org_id":"org_1","sid":"ses_1","act":{"sub":"cli_web","act":{"sub":"cli_app"}},` +
		`"trace_id":"0af7651916cd43dd8448eb211c80319c","resource":{"type":"deal","id":"dea_1"},"reasons":["scope_missing"],"details":{"stage":"won"}}` + "\n"
	if buf.String() != want {
		t.Fatalf("got  %swant %s", buf.String(), want)
	}
}

// 主体を書いたイベントに、ctx の別の人の sid や Org を混ぜない。
func TestSubjectIsNotMixed(t *testing.T) {
	var m Memory
	r := recorder(t, &m)
	ctx := WithSubject(context.Background(), alice)
	ev := Event{Type: "sales.imports.finish", Result: Success}
	if err := r.Record(ctx, ev); err != nil {
		t.Fatal(err)
	}
	ev.Actor = Actor{Type: ActorSystem}
	if err := r.Record(ctx, ev); err != nil {
		t.Fatal(err)
	}
	es := m.Events()
	if es[0].SID != "ses_1" || es[0].ID == "" || es[0].ID == es[1].ID || es[1].Subject != ev.Subject {
		t.Fatalf("got %+v", es)
	}
	ev.Subject = Subject{OrgID: "org_2"}
	if err := r.Record(ctx, ev); err == nil {
		t.Fatal("a subject without an actor: want an error")
	}
}

func TestInvalidEvents(t *testing.T) {
	var m Memory
	r := recorder(t, &m)
	ok := Event{Type: "sales.deals.get", Result: Success, Subject: alice}
	for name, edit := range map[string]func(*Event){
		"no type":                   func(e *Event) { e.Type = "" },
		"type with a newline":       func(e *Event) { e.Type = "sales.deals\n" },
		"upper case":                func(e *Event) { e.Type = "sales.Deals" },
		"no result":                 func(e *Event) { e.Result = "" },
		"no actor":                  func(e *Event) { e.Subject = Subject{} },
		"user without an ID":        func(e *Event) { e.Actor.ID = "" },
		"impersonation without act": func(e *Event) { e.Impersonation, e.Act = true, nil },
	} {
		e := ok
		edit(&e)
		if err := r.Record(context.Background(), e); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if len(m.Events()) != 0 {
		t.Fatalf("invalid events were written: %+v", m.Events())
	}
	for _, s := range []string{"", "Sales", "a b"} {
		if _, err := New(s, &m); err == nil {
			t.Errorf("service %q: want an error", s)
		}
	}
	if _, err := New("sales", nil); err == nil {
		t.Error("no sink: want an error")
	}
}

func TestRedaction(t *testing.T) {
	type login struct {
		Password string `json:"password"`
		Note     string `json:"note"`
	}
	details := map[string]any{
		"access_token": "x1-leak", "X-Api-Key": "x2-leak", "clientSecret": "x3-leak", "Set-Cookie": []string{"x4-leak"},
		"nested": []any{map[string]any{"passwd": "x5-leak"}, login{Password: "x6-leak", Note: "keep-note"}},
		"raw":    json.RawMessage(`{"refresh_token":"x7-leak"}`),
		"header": "Authorization: Bearer x8-leak-abcdef", "jwt": "eyJhbGciOi.x9-leak.sig", "text": "used sat_01JB0000000000000000000000.x10-leakleak here", "pat": "iampat_x12_leakleak",
		"token_ref": map[string]any{"id": "x13-leak"}, "ref": "sat_01JB0000000000000000000001",
		"pem":           "-----BEGIN PRIVATE KEY-----\nx11-leak",
		"credential_id": "crd_keep", "token_type": "keep-type", "count": 9007199254740993,
	}
	b, err := Marshal(Event{Type: "a.b", Details: details})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "leak") {
		t.Fatalf("leaked: %s", b)
	}
	for _, keep := range []string{"sat_01JB0000000000000000000001", "crd_keep", "keep-type", "keep-note", "9007199254740993"} {
		if !strings.Contains(string(b), keep) {
			t.Errorf("%s was lost: %s", keep, b)
		}
	}
	if details["access_token"] != "x1-leak" {
		t.Fatal("the caller's details were changed")
	}
}

func TestDetailsLimit(t *testing.T) {
	b, err := Marshal(Event{Type: "a.b", Details: map[string]any{"x": strings.Repeat("a", MaxDetails)}})
	if err != nil || len(b) > 1000 || !strings.Contains(string(b), "details_dropped") {
		t.Fatalf("got %d bytes, %v", len(b), err)
	}
	if _, err := Marshal(Event{Type: "a.b", Details: map[string]any{"x": func() {}}}); err == nil {
		t.Fatal("details that are not JSON: want an error")
	}
}

type failing struct{}

func (failing) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestWriter(t *testing.T) {
	var buf bytes.Buffer
	r := recorder(t, NewWriter(&buf))
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if err := r.Record(context.Background(), Event{Type: "a.b", Result: Success, Subject: alice, Details: map[string]any{"x": "1\n2"}}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(lines) != 50 {
		t.Fatalf("%d lines", len(lines))
	}
	for _, l := range lines {
		if !json.Valid([]byte(l)) {
			t.Fatalf("not JSON: %s", l)
		}
	}
	if err := recorder(t, NewWriter(failing{})).Record(context.Background(), Event{Type: "a.b", Result: Success, Subject: alice}); err == nil {
		t.Fatal("a failed write: want an error")
	}
}

func TestTrace(t *testing.T) {
	const id = "0af7651916cd43dd8448eb211c80319c"
	for v, want := range map[string]string{
		"00-" + id + "-b7ad6b7169203331-01":                       id,
		"01-" + id + "-b7ad6b7169203331-01-extra":                 id, // 先の版は、知っている部分だけ読む
		"00-" + id + "-b7ad6b7169203331-01-extra":                 "",
		"ff-" + id + "-b7ad6b7169203331-01":                       "",
		"00-" + id + "-0000000000000000-01":                       "",
		"00-00000000000000000000000000000000-b7ad6b7169203331-01": "",
		"00-" + strings.ToUpper(id) + "-b7ad6b7169203331-01":      "",
		"": "", "x\n": "",
	} {
		if got, ok := ParseTraceparent(v); got != want || ok != (want != "") {
			t.Errorf("%q: %q %v", v, got, ok)
		}
	}
	ctx := WithTraceID(context.Background(), NewTraceID())
	if got, ok := ParseTraceparent(Traceparent(ctx)); !ok || got != TraceID(ctx) {
		t.Fatalf("round trip: %q", got)
	}
	if Traceparent(context.Background()) != "" || TraceID(WithTraceID(context.Background(), "bad")) != "" {
		t.Fatal("no trace: want empty")
	}
}
