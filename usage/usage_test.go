package usage

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/imohiyoko/imohiyoko-go/audit"
)

var alice = audit.Subject{Actor: audit.Actor{Type: audit.ActorUser, ID: "usr_1"}, OrgID: "org_1", SID: "ses_1"}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time  { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) set(t time.Time) { c.mu.Lock(); c.t = t; c.mu.Unlock() }

func counter(t *testing.T, s Sink, o Options) (*Counter, *clock) {
	t.Helper()
	clk := &clock{t: time.Date(2026, 12, 27, 3, 10, 0, 0, time.UTC)}
	o.Now = clk.now
	if o.PrefixKey == nil {
		o.PrefixKey = []byte("test-key")
	}
	c, err := New("sales", s, o)
	if err != nil {
		t.Fatal(err)
	}
	return c, clk
}

type asnTable map[string]uint32

func (a asnTable) LookupASN(addr netip.Addr) (uint32, string, bool) {
	for p, asn := range a {
		if netip.MustParsePrefix(p).Contains(addr) {
			return asn, "AS" + p, true
		}
	}
	return 0, "", false
}

func TestSpecUAClass(t *testing.T) {
	b, err := os.ReadFile("../spec/usage/ua_class.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ UA, Want string }
	if err := json.Unmarshal(b, &cases); err != nil || len(cases) == 0 {
		t.Fatalf("cases: %v", err)
	}
	for _, c := range cases {
		if got := UAClass(c.UA); got != c.Want {
			t.Errorf("UAClass(%q) = %q, want %q", c.UA, got, c.Want)
		}
	}
}

func TestUAClassIgnoresVersions(t *testing.T) {
	a := UAClass("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36")
	b := UAClass("Mozilla/5.0 (Windows NT 11.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.86 Safari/537.36")
	if a != b || !IsBrowser(a) {
		t.Fatalf("%q != %q", a, b)
	}
	if UAClass("MyTool/1.0") != UAClass("MyTool/2.3") {
		t.Fatal("other products should ignore versions")
	}
}

func TestNetworkOf(t *testing.T) {
	r := asnTable{"203.0.113.0/24": 64500}
	if n := NetworkOf(netip.MustParseAddr("::ffff:203.0.113.7"), r, nil); n.ID != "as64500" || n.ASN != 64500 {
		t.Fatalf("got %+v", n)
	}
	k := []byte("k")
	a := NetworkOf(netip.MustParseAddr("198.51.100.1"), r, k)
	b := NetworkOf(netip.MustParseAddr("198.51.100.200"), nil, k)
	c := NetworkOf(netip.MustParseAddr("198.51.101.1"), nil, k)
	if a.ID != b.ID || a.ID == c.ID || !strings.HasPrefix(a.ID, "pfx:") || strings.Contains(a.ID, "198") {
		t.Fatalf("same /24 must match, others not, and the address must not show: %v %v %v", a, b, c)
	}
	if NetworkOf(netip.MustParseAddr("198.51.100.1"), nil, []byte("other")).ID == a.ID {
		t.Fatal("a different key must give a different ID")
	}
	v6a := NetworkOf(netip.MustParseAddr("2001:db8:1:2::1"), nil, k)
	v6b := NetworkOf(netip.MustParseAddr("2001:db8:1:ffff::1"), nil, k)
	if v6a.ID != v6b.ID {
		t.Fatal("same /48 must match")
	}
	if NetworkOf(netip.Addr{}, nil, k).ID != "unknown" {
		t.Fatal("no address")
	}
}

func TestCounterRollsUp(t *testing.T) {
	var m Memory
	c, clk := counter(t, &m, Options{Networks: asnTable{"203.0.113.0/24": 64500}})
	ctx := audit.WithSubject(context.Background(), alice)
	ua := "curl/8.11.1"
	addr := netip.MustParseAddr("203.0.113.9")
	for range 3 {
		c.Add(ctx, Call{ClientID: "cli_web", Operation: "GET /v1/deals", UserAgent: ua, Addr: addr})
	}
	c.Add(ctx, Call{ClientID: "cli_web", Operation: "GET /v1/deals", UserAgent: ua, Addr: addr, Failure: true})
	c.Add(context.Background(), Call{Operation: "GET /v1/deals"}) // 主体が無い
	c.Add(context.Background(), Call{Subject: audit.Subject{Actor: audit.Actor{Type: audit.ActorAnonymous}}})
	bob := audit.Subject{Actor: audit.Actor{Type: audit.ActorServiceAccount, ID: "sva_1"}, OrgID: "org_2"}
	c.Add(ctx, Call{Subject: bob, Operation: "POST /v1/sync", UserAgent: "Go-http-client/2.0"}) // ctx の主体と混ぜない

	clk.set(time.Date(2026, 12, 27, 4, 0, 5, 0, time.UTC))
	if err := c.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	rs := m.Rollups()
	if len(rs) != 2 {
		t.Fatalf("got %d rollups: %+v", len(rs), rs)
	}
	start, end := time.Date(2026, 12, 27, 3, 0, 0, 0, time.UTC), time.Date(2026, 12, 27, 4, 0, 0, 0, time.UTC)
	want := Rollup{Version: 1, Type: Type, Service: "sales", Start: start, End: end, Actor: alice.Actor, OrgID: "org_1",
		ClientID: "cli_web", Operation: "GET /v1/deals", UAClass: "cli/curl",
		Network: Network{ID: "as64500", ASN: 64500, Org: "AS203.0.113.0/24"}, Success: 3, Failure: 1}
	if rs[1] != want {
		t.Fatalf("got  %+v\nwant %+v", rs[1], want)
	}
	if rs[0].Actor != bob.Actor || rs[0].OrgID != "org_2" || rs[0].Network.ID != "unknown" || rs[0].UAClass != "lib/go" {
		t.Fatalf("got %+v", rs[0])
	}
	// 次の枠は前の枠の終わりから始まる
	c.Add(ctx, Call{Operation: "x"})
	clk.set(time.Date(2026, 12, 27, 5, 0, 1, 0, time.UTC))
	c.Flush(ctx)
	if rs := m.Rollups(); len(rs) != 3 || !rs[2].Start.Equal(end) || !rs[2].End.Equal(end.Add(time.Hour)) {
		t.Fatalf("got %+v", rs[len(rs)-1])
	}
	// 何も無ければ出さない
	clk.set(time.Date(2026, 12, 27, 6, 0, 1, 0, time.UTC))
	c.Flush(ctx)
	if len(m.Rollups()) != 3 {
		t.Fatal("an empty window should write nothing")
	}
}

func TestCounterKeepsWindowsWhenFlushIsLate(t *testing.T) {
	var m Memory
	c, clk := counter(t, &m, Options{})
	ctx := audit.WithSubject(context.Background(), alice)
	c.Add(ctx, Call{Operation: "a"})
	clk.set(time.Date(2026, 12, 27, 4, 0, 1, 0, time.UTC)) // 定期の Flush より先に次の枠の呼び出しが来る
	c.Add(ctx, Call{Operation: "a"})
	c.Add(ctx, Call{Operation: "a"})
	clk.set(time.Date(2026, 12, 27, 5, 30, 0, 0, time.UTC))
	c.Add(ctx, Call{Operation: "a"})
	clk.set(time.Date(2026, 12, 27, 5, 40, 0, 0, time.UTC))
	if err := c.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	h := func(hh, mm int) time.Time { return time.Date(2026, 12, 27, hh, mm, 0, 0, time.UTC) }
	want := []struct {
		start, end time.Time
		n          uint64
	}{{h(3, 0), h(4, 0), 1}, {h(4, 0), h(5, 0), 2}, {h(5, 0), h(5, 40), 1}}
	rs := m.Rollups()
	if len(rs) != len(want) {
		t.Fatalf("got %+v", rs)
	}
	for i, w := range want {
		if !rs[i].Start.Equal(w.start) || !rs[i].End.Equal(w.end) || rs[i].Calls() != w.n {
			t.Fatalf("%d: got %v-%v %d, want %v-%v %d", i, rs[i].Start, rs[i].End, rs[i].Calls(), w.start, w.end, w.n)
		}
	}
	// 途中で区切った後は、区切った時刻から始まる
	c.Add(ctx, Call{Operation: "a"})
	clk.set(h(6, 0))
	c.Flush(ctx)
	if r := m.Rollups()[3]; !r.Start.Equal(h(5, 40)) || !r.End.Equal(h(6, 0)) {
		t.Fatalf("got %v-%v", r.Start, r.End)
	}
}

func TestComboIsUnambiguous(t *testing.T) {
	a := Rollup{Operation: "GET /v1 x", ClientID: "y"}
	b := Rollup{Operation: "GET /v1", ClientID: "x y"}
	if a.Combo() == b.Combo() {
		t.Fatalf("both are %q", a.Combo())
	}
}

func TestCounterBoundsMemory(t *testing.T) {
	var m Memory
	c, _ := counter(t, &m, Options{MaxKeys: 10})
	ctx := audit.WithSubject(context.Background(), alice)
	for i := range 100 {
		c.Add(ctx, Call{Operation: "op", UserAgent: "Tool" + strings.Repeat("x", i) + "/1"})
	}
	other := audit.Subject{Actor: audit.Actor{Type: audit.ActorUser, ID: "usr_2"}}
	for i := range 10 {
		c.Add(ctx, Call{Subject: other, Operation: "op", UserAgent: "Other" + strings.Repeat("y", i) + "/1"})
	}
	c.Flush(ctx)
	rs := m.Rollups()
	if len(rs) > 11 {
		t.Fatalf("%d keys, want at most 11", len(rs))
	}
	var total uint64
	for _, r := range rs {
		total += r.Calls()
	}
	if total+c.Dropped() != 110 {
		t.Fatalf("counted %d + dropped %d, want 110", total, c.Dropped())
	}
	found := false
	for _, r := range rs {
		if r.Actor == alice.Actor && r.UAClass == Other {
			found = r.Calls() == 90
		}
	}
	if !found || c.Dropped() != 10 {
		t.Fatalf("overflow: %+v dropped=%d", rs, c.Dropped())
	}
}

func TestMiddleware(t *testing.T) {
	var m Memory
	c, _ := counter(t, &m, Options{})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/deals/{id}", func(w http.ResponseWriter, r *http.Request) {
		switch r.PathValue("id") {
		case "forbidden":
			w.WriteHeader(http.StatusForbidden)
		case "broken":
			w.WriteHeader(http.StatusInternalServerError)
		case "hint":
			w.WriteHeader(http.StatusEarlyHints)
			w.Write([]byte("ok"))
		default:
			w.Write([]byte("ok"))
		}
	})
	auth := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(audit.WithSubject(r.Context(), alice)))
		})
	}
	h := auth(c.Middleware(mux, HTTPOptions{ClientID: func(*http.Request) string { return "cli_web" }}))
	for _, id := range []string{"1", "2", "forbidden", "broken", "hint"} {
		req := httptest.NewRequest("GET", "/v1/deals/"+id, nil)
		req.RemoteAddr = "198.51.100.7:4431"
		req.Header.Set("User-Agent", "curl/8.0")
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	c.Flush(context.Background())
	rs := m.Rollups()
	if len(rs) != 1 {
		t.Fatalf("got %+v", rs)
	}
	r := rs[0]
	if r.Operation != "GET /v1/deals/{id}" || r.Success != 3 || r.Failure != 1 || r.ClientID != "cli_web" ||
		r.UAClass != "cli/curl" || !strings.HasPrefix(r.Network.ID, "pfx:") {
		t.Fatalf("got %+v", r)
	}
}

type hijackRecorder struct {
	*httptest.ResponseRecorder
	hijacked bool
}

func (h *hijackRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h.hijacked = true
	a, b := net.Pipe()
	b.Close()
	return a, bufio.NewReadWriter(bufio.NewReader(a), bufio.NewWriter(a)), nil
}

func TestMiddlewareKeepsHijackAndFlushError(t *testing.T) {
	var m Memory
	c, clk := counter(t, &m, Options{})
	h := c.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("not a Hijacker")
			return
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		conn.Close()
	}), HTTPOptions{Operation: func(*http.Request) string { return "GET /ws" }})
	rec := &hijackRecorder{ResponseRecorder: httptest.NewRecorder()}
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/ws", nil).WithContext(audit.WithSubject(context.Background(), alice)))
	if !rec.hijacked {
		t.Fatal("the original writer was not hijacked")
	}
	// 対応していない writer では ErrNotSupported
	h2 := c.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, _, err := w.(http.Hijacker).Hijack(); !errors.Is(err, http.ErrNotSupported) {
			t.Errorf("got %v", err)
		}
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Errorf("flush: %v", err)
		}
	}), HTTPOptions{})
	h2.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/x", nil).WithContext(audit.WithSubject(context.Background(), alice)))
	clk.set(time.Date(2026, 12, 27, 4, 0, 1, 0, time.UTC))
	c.Flush(context.Background())
	if rs := m.Rollups(); len(rs) != 2 || rs[0].Success != 1 || rs[0].Operation != "GET /ws" {
		t.Fatalf("got %+v", rs)
	}
}

func TestWriters(t *testing.T) {
	r := Rollup{Version: 1, Type: Type, Service: "sales", Start: time.Unix(0, 0).UTC(), End: time.Unix(3600, 0).UTC(),
		Actor: alice.Actor, OrgID: "org_1", ClientID: "cli_web", Operation: "GET /v1/deals", UAClass: "cli/curl",
		Network: Network{ID: "as64500", ASN: 64500, Org: "Example"}, Success: 5, Failure: 2}
	var buf bytes.Buffer
	if err := NewWriter(&buf).WriteRollups(context.Background(), []Rollup{r}); err != nil {
		t.Fatal(err)
	}
	want := `{"v":1,"type":"usage.rollup","service":"sales","start":"1970-01-01T00:00:00Z","end":"1970-01-01T01:00:00Z",` +
		`"actor":{"type":"user","id":"usr_1"},"org_id":"org_1","client_id":"cli_web","operation":"GET /v1/deals","ua_class":"cli/curl",` +
		`"network":{"id":"as64500","asn":64500,"org":"Example"},"success":5,"failure":2}` + "\n"
	if buf.String() != want {
		t.Fatalf("got  %swant %s", buf.String(), want)
	}
	buf.Reset()
	if err := NewOCSFWriter(&buf).WriteRollups(context.Background(), []Rollup{r}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %s", buf.String())
	}
	var v struct {
		Class    int   `json:"class_uid"`
		TypeUID  int   `json:"type_uid"`
		Status   int   `json:"status_id"`
		Count    int   `json:"count"`
		Start    int64 `json:"start_time"`
		End      int64 `json:"end_time"`
		API      struct{ Operation string }
		Endpoint struct {
			UID string
			AS  struct{ Number int } `json:"autonomous_system"`
		} `json:"src_endpoint"`
	}
	json.Unmarshal([]byte(lines[1]), &v)
	if v.Class != 6003 || v.TypeUID != 600399 || v.Status != 2 || v.Count != 2 || v.End != 3600000 || v.API.Operation != "GET /v1/deals" || v.Endpoint.AS.Number != 64500 {
		t.Fatalf("got %+v", v)
	}
}

func TestRunFlushesOnStop(t *testing.T) {
	var m Memory
	c, _ := counter(t, &m, Options{})
	c.Add(audit.WithSubject(context.Background(), alice), Call{Operation: "x"})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx, nil); close(done) }()
	cancel()
	<-done
	if len(m.Rollups()) != 1 {
		t.Fatal("Run should flush when stopped")
	}
}

func TestLoadOrCreateKey(t *testing.T) {
	path := t.TempDir() + "/usage.key"
	k1, err := LoadOrCreateKey(path)
	if err != nil || len(k1) != 32 {
		t.Fatalf("%v %d", err, len(k1))
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	k2, err := LoadOrCreateKey(path)
	if err != nil || !bytes.Equal(k1, k2) {
		t.Fatal("the key should be reused")
	}
	os.WriteFile(path, []byte("short"), 0o600)
	if _, err := LoadOrCreateKey(path); err == nil {
		t.Fatal("a broken key should be refused")
	}
	dangling := filepath.Join(t.TempDir(), "dangling")
	os.Symlink(filepath.Join(t.TempDir(), "missing"), dangling)
	if _, err := LoadOrCreateKey(dangling); err == nil {
		t.Fatal("a dangling link should be an error, not a loop")
	}
	// 同時に作っても、全員が同じ鍵を受け取る
	path = filepath.Join(t.TempDir(), "race")
	keys := make([][]byte, 8)
	var wg sync.WaitGroup
	for i := range keys {
		wg.Go(func() {
			k, err := LoadOrCreateKey(path)
			if err != nil {
				t.Error(err)
			}
			keys[i] = k
		})
	}
	wg.Wait()
	for _, k := range keys[1:] {
		if !bytes.Equal(k, keys[0]) {
			t.Fatal("concurrent callers got different keys")
		}
	}
	if ents, _ := os.ReadDir(filepath.Dir(path)); len(ents) != 1 {
		t.Fatalf("temporary files left: %d", len(ents))
	}
}

// 1 人が組み合わせを増やし続けても、ほかの主体を数えられる。
func TestCounterBoundsPerActor(t *testing.T) {
	var m Memory
	c, _ := counter(t, &m, Options{MaxKeys: 100, MaxKeysPerActor: 5})
	ctx := audit.WithSubject(context.Background(), alice)
	bob := audit.Subject{Actor: audit.Actor{Type: audit.ActorUser, ID: "usr_2"}}
	for range 2 { // 次の枠では数え直す
		for i := range 500 {
			c.Add(ctx, Call{Operation: "op", UserAgent: "Tool" + strings.Repeat("x", i%150) + "/1"})
		}
		c.Add(ctx, Call{Subject: bob, Operation: "op", UserAgent: "curl/8"})
		m = Memory{}
		c.Flush(ctx)
		n, other, seen := 0, uint64(0), false
		for _, r := range m.Rollups() {
			switch {
			case r.Actor == bob.Actor:
				seen = r.Operation == "op" && r.Calls() == 1
			case r.UAClass == Other:
				other = r.Calls()
			default:
				n++
			}
		}
		if n != 5 || other == 0 || !seen || c.Dropped() != 0 {
			t.Fatalf("keys=%d other=%d bob=%v dropped=%d", n, other, seen, c.Dropped())
		}
	}
}

// Org を変え続けても、Org ごとのまとめで全体の枠を埋められない。
func TestCounterBoundsPerActorAcrossOrgs(t *testing.T) {
	var m Memory
	c, _ := counter(t, &m, Options{MaxKeys: 100, MaxKeysPerActor: 20})
	ctx := context.Background()
	for i := range 200 {
		c.Add(ctx, Call{Subject: audit.Subject{Actor: alice.Actor, OrgID: "org_" + strconv.Itoa(i)}, Operation: "op", UserAgent: "curl/8"})
	}
	bob := audit.Actor{Type: audit.ActorUser, ID: "usr_2"}
	c.Add(ctx, Call{Subject: audit.Subject{Actor: bob, OrgID: "org_1"}, Operation: "op", UserAgent: "curl/8"})
	c.Flush(ctx)
	n, total, seen := 0, uint64(0), false
	for _, r := range m.Rollups() {
		if r.Actor == bob {
			seen = r.Operation == "op"
			continue
		}
		n++
		total += r.Calls()
	}
	if n != 23 || total != 200 || !seen || c.Dropped() != 0 { // 20 + Org ごとのまとめ 2 + 全部のまとめ 1
		t.Fatalf("keys=%d total=%d bob=%v dropped=%d", n, total, seen, c.Dropped())
	}
}
