package baseline

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/imohiyoko/imohiyoko-go/audit"
	"github.com/imohiyoko/imohiyoko-go/usage"
)

var (
	alice = audit.Actor{Type: audit.ActorUser, ID: "usr_1"}
	agent = audit.Actor{Type: audit.ActorServiceAccount, ID: "sva_1"}
	t0    = time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC) // 月曜
	home  = usage.Network{ID: "as2516", ASN: 2516, Org: "KDDI"}
	vps   = usage.Network{ID: "as14061", ASN: 14061, Org: "DigitalOcean"}
)

const chrome = "browser/chrome/windows"

func detector(t *testing.T, cfg Config) (*Detector, *MemoryStore) {
	t.Helper()
	s := &MemoryStore{}
	d, err := New(s, []byte("0123456789abcdef"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return d, s
}

func roll(a audit.Actor, start time.Time, op, ua string, n usage.Network, ok, fail uint64) usage.Rollup {
	return usage.Rollup{Version: 1, Type: usage.Type, Service: "sales", Start: start, End: start.Add(time.Hour), Actor: a, OrgID: "org_1",
		ClientID: "cli_web", Operation: op, UAClass: ua, Network: n, Success: ok, Failure: fail}
}

// office は平日の 9 時から 18 時（UTC）に、いつもの 2 つの操作を自宅の回線と Chrome で呼ぶ。
func office(t *testing.T, d *Detector, a audit.Actor, from time.Time, days int) []Finding {
	t.Helper()
	var all []Finding
	for day := range days {
		for h := 9; h < 18; h++ {
			start := from.AddDate(0, 0, day).Add(time.Duration(h) * time.Hour)
			if wd := start.Weekday(); wd == time.Saturday || wd == time.Sunday {
				continue
			}
			fs, err := d.Observe(context.Background(), []usage.Rollup{
				roll(a, start, "GET /v1/deals", chrome, home, 40, 0),
				roll(a, start, "POST /v1/deals", chrome, home, 8, 0),
			})
			if err != nil {
				t.Fatal(err)
			}
			all = append(all, fs...)
		}
	}
	return all
}

func atLeast(fs []Finding, l Level) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.Level >= l {
			out = append(out, f)
		}
	}
	return out
}

func TestSteadyUseIsQuiet(t *testing.T) {
	d, s := detector(t, Config{})
	if fs := atLeast(office(t, d, alice, t0, 28), Medium); len(fs) != 0 {
		t.Fatalf("steady use raised %+v", fs)
	}
	if n := s.Bytes() / s.Len(); n > 4096 {
		t.Fatalf("a profile takes %d bytes", n)
	}
}

func TestStolenTokenFromNewNetworkAndTool(t *testing.T) {
	d, _ := detector(t, Config{})
	office(t, d, alice, t0, 21)
	at := t0.AddDate(0, 0, 22).Add(2 * time.Hour) // 火曜の夜中
	fs, err := d.Observe(context.Background(), []usage.Rollup{roll(alice, at, "GET /v1/deals", "cli/curl", vps, 300, 0)})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Fatalf("got %+v", fs)
	}
	f := fs[0]
	if f.Level != High || !slices.Contains(f.Reasons, ReasonNewNetwork) || !slices.Contains(f.Reasons, ReasonNewUAClass) || f.ColdStart {
		t.Fatalf("got %+v", f)
	}
	if !slices.Contains(f.New, "network as14061 (DigitalOcean)") || len(f.Usual) == 0 {
		t.Fatalf("explanation: %+v", f)
	}
	// 同じ理由は 24 時間は繰り返さない。保留なので、いつもの値にもならない
	fs, _ = d.Observe(context.Background(), []usage.Rollup{roll(alice, at.Add(time.Hour), "GET /v1/deals", "cli/curl", vps, 300, 0)})
	if len(fs) != 0 {
		t.Fatalf("repeat: %+v", fs)
	}
	fs, _ = d.Observe(context.Background(), []usage.Rollup{roll(alice, at.Add(25*time.Hour), "GET /v1/deals", "cli/curl", vps, 300, 0)})
	if len(atLeast(fs, High)) != 1 {
		t.Fatalf("after the repeat window, a held pattern should still look new: %+v", fs)
	}
}

func TestConfirmLearnsAndRejectForgets(t *testing.T) {
	ctx := context.Background()
	for _, confirm := range []bool{true, false} {
		d, _ := detector(t, Config{})
		office(t, d, alice, t0, 21)
		at := t0.AddDate(0, 0, 23).Add(10 * time.Hour)
		travel := usage.Network{ID: "as9605", ASN: 9605, Org: "NTT Docomo"}
		fs, _ := d.Observe(ctx, []usage.Rollup{roll(alice, at, "GET /v1/deals", chrome, travel, 60, 0)})
		if len(fs) != 1 || fs[0].Level != Medium {
			t.Fatalf("travel: %+v", fs)
		}
		if confirm {
			f, err := d.Confirm(ctx, alice, at.Add(2*time.Hour))
			if err != nil || f == nil || f.Level != Low || f.Previous != Medium {
				t.Fatalf("confirm: %+v %v", f, err)
			}
		} else if err := d.Reject(ctx, alice); err != nil {
			t.Fatal(err)
		}
		fs, _ = d.Observe(ctx, []usage.Rollup{roll(alice, at.Add(26*time.Hour), "GET /v1/deals", chrome, travel, 60, 0)})
		if confirm && len(atLeast(fs, Medium)) != 0 {
			t.Fatalf("confirmed network raised again: %+v", fs)
		}
		if !confirm && len(atLeast(fs, Medium)) != 1 {
			t.Fatalf("rejected network should still be new: %+v", fs)
		}
	}
}

func TestHeldPatternIsLearnedAfterHold(t *testing.T) {
	ctx := context.Background()
	d, _ := detector(t, Config{})
	office(t, d, alice, t0, 21)
	at := t0.AddDate(0, 0, 22).Add(10 * time.Hour)
	mobile := usage.Network{ID: "as9605", ASN: 9605}
	fs, _ := d.Observe(ctx, []usage.Rollup{roll(alice, at, "GET /v1/deals", chrome, mobile, 60, 0)})
	if len(fs) != 1 {
		t.Fatalf("got %+v", fs)
	}
	// 72 時間たって何も無ければ入れる。その後の同じネットワークは新しくない
	office(t, d, alice, at.Add(4*24*time.Hour).Truncate(24*time.Hour), 1)
	fs, _ = d.Observe(ctx, []usage.Rollup{roll(alice, at.Add(6*24*time.Hour), "GET /v1/deals", chrome, mobile, 60, 0)})
	if len(atLeast(fs, Medium)) != 0 {
		t.Fatalf("got %+v", fs)
	}
}

func TestVolumeSpike(t *testing.T) {
	d, _ := detector(t, Config{})
	office(t, d, alice, t0, 28)
	at := t0.AddDate(0, 0, 28).Add(11 * time.Hour) // 月曜 11 時
	fs, _ := d.Observe(context.Background(), []usage.Rollup{roll(alice, at, "GET /v1/deals", chrome, home, 3000, 0)})
	if len(fs) != 1 || !slices.Contains(fs[0].Reasons, ReasonVolumeSpike) || fs[0].Level != Medium {
		t.Fatalf("got %+v", fs)
	}
	d2, _ := detector(t, Config{Weight: func(_, op string) float64 {
		if op == "POST /v1/agent" {
			return 50
		}
		return 1
	}})
	office(t, d2, alice, t0, 28)
	fs, _ = d2.Observe(context.Background(), []usage.Rollup{
		roll(alice, at, "GET /v1/deals", chrome, home, 40, 0), roll(alice, at, "POST /v1/agent", chrome, home, 20, 0)})
	if len(fs) != 1 || !slices.Contains(fs[0].Reasons, ReasonVolumeSpike) {
		t.Fatalf("a heavy operation should weigh more: %+v", fs)
	}
}

func TestFailureSpike(t *testing.T) {
	d, _ := detector(t, Config{})
	fs, _ := d.Observe(context.Background(), []usage.Rollup{roll(alice, t0, "DELETE /v1/admin/users/{id}", chrome, home, 5, 40)})
	if len(fs) != 1 || !slices.Contains(fs[0].Reasons, ReasonFailureSpike) || !fs[0].ColdStart || fs[0].Level != Low {
		t.Fatalf("a new user probing should raise a cold-start finding: %+v", fs)
	}
}

func TestColdStartUsesGroup(t *testing.T) {
	d, _ := detector(t, Config{})
	for i := range 30 {
		office(t, d, audit.Actor{Type: audit.ActorUser, ID: "usr_peer" + string(rune('a'+i))}, t0, 14)
	}
	newbie := audit.Actor{Type: audit.ActorUser, ID: "usr_new"}
	at := t0.AddDate(0, 0, 15).Add(10 * time.Hour)
	fs, _ := d.Observe(context.Background(), []usage.Rollup{roll(newbie, at, "GET /v1/deals", chrome, home, 40, 0)})
	if len(fs) != 0 {
		t.Fatalf("a newcomer who uses the app like the group: %+v", fs)
	}
	other := audit.Actor{Type: audit.ActorUser, ID: "usr_new2"}
	fs, _ = d.Observe(context.Background(), []usage.Rollup{roll(other, at, "GET /v1/deals", "cli/curl", vps, 200, 0)})
	if len(fs) != 1 || !fs[0].ColdStart || fs[0].Level != Medium {
		t.Fatalf("a newcomer unlike the group: %+v", fs)
	}
}

func TestServiceAccountWithBrowser(t *testing.T) {
	d, _ := detector(t, Config{})
	aws := usage.Network{ID: "as16509", ASN: 16509}
	for h := range 24 * 14 {
		start := t0.Add(time.Duration(h) * time.Hour)
		d.Observe(context.Background(), []usage.Rollup{roll(agent, start, "POST /v1/sync", "lib/go", aws, 30, 0)})
	}
	at := t0.AddDate(0, 0, 14).Add(3 * time.Hour)
	fs, _ := d.Observe(context.Background(), []usage.Rollup{
		roll(agent, at, "POST /v1/sync", "lib/go", aws, 30, 0), roll(agent, at, "GET /v1/deals", chrome, aws, 40, 0)})
	if len(fs) != 1 || fs[0].Level != High || !slices.Contains(fs[0].Reasons, ReasonBrowserForAgent) {
		t.Fatalf("got %+v", fs)
	}
}

func TestForget(t *testing.T) {
	d, s := detector(t, Config{})
	office(t, d, alice, t0, 1)
	before := s.Len()
	if err := d.Forget(context.Background(), alice); err != nil || s.Len() != before-1 {
		t.Fatalf("forget: %v %d -> %d", err, before, s.Len())
	}
}

func TestProfileRoundTrip(t *testing.T) {
	d, s := detector(t, Config{})
	office(t, d, alice, t0, 21)
	d.Observe(context.Background(), []usage.Rollup{roll(alice, t0.AddDate(0, 0, 22), "GET /v1/deals", "cli/curl", vps, 300, 0)})
	b, _ := s.Load(context.Background(), actorKey(alice))
	p, err := unmarshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if string(p.marshal()) != string(b) || len(p.pending) != 1 || len(p.top) == 0 || p.level != High {
		t.Fatalf("round trip: %+v", p)
	}
	if _, err := unmarshal(b[:len(b)-1]); err == nil {
		t.Fatal("a cut row should not read")
	}
	if _, err := unmarshal(append([]byte{9}, b[1:]...)); err == nil {
		t.Fatal("an unknown version should not read")
	}
	s.Save(context.Background(), actorKey(alice), []byte("broken"))
	if _, err := d.Observe(context.Background(), []usage.Rollup{roll(alice, t0.AddDate(0, 0, 23), "GET /v1/deals", chrome, home, 1, 0)}); err != nil {
		t.Fatalf("a broken row should be replaced, not fail: %v", err)
	}
}

func TestOutputs(t *testing.T) {
	f := Finding{Actor: alice, OrgID: "org_1", Start: t0, End: t0.Add(time.Hour), Level: High, Previous: Low,
		Reasons: []string{ReasonNewNetwork, ReasonNewUAClass}, New: []string{"network as14061"}, Calls: 300}
	c := CAEP(f)
	if c["principal"] != "USER" || c["current_level"] != "HIGH" || c["previous_level"] != "LOW" || c["risk_reason"] != ReasonNewNetwork ||
		c["event_timestamp"] != t0.Add(time.Hour).Unix() {
		t.Fatalf("caep: %+v", c)
	}
	f.Previous = None
	if _, ok := CAEP(f)["previous_level"]; ok {
		t.Fatal("unknown previous level should be left out")
	}
	o := OCSF(f)
	if o["class_uid"] != 2004 || o["type_uid"] != 200401 || o["severity_id"] != 4 {
		t.Fatalf("ocsf: %+v", o)
	}
}

func TestNewRequiresKeyAndStore(t *testing.T) {
	if _, err := New(nil, []byte("0123456789abcdef"), Config{}); err == nil {
		t.Fatal("no store")
	}
	if _, err := New(&MemoryStore{}, []byte("short"), Config{}); err == nil {
		t.Fatal("short key")
	}
}
