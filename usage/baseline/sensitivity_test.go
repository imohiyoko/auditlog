package baseline

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/imohiyoko/imohiyoko-go/usage"
)

// sensitiveOps は重要な API（confidential が 6 つ、restricted が 2 つ）。
var sensitiveOps = []string{
	"GET /v1/customers/{id}", "GET /v1/customers", "GET /v1/contracts/{id}", "GET /v1/invoices", "GET /v1/payroll",
	"GET /v1/members", "GET /v1/export", "GET /v1/audit-log",
}

func salesTiers() Catalog {
	t := Tiers{"GET /v1/deals": TierInternal, "POST /v1/deals": TierInternal}
	for _, op := range sensitiveOps {
		t[op] = TierConfidential
	}
	t["GET /v1/export"] = TierRestricted
	t["GET /v1/audit-log"] = TierRestricted
	return Catalog{"sales": t}
}

func observe(t *testing.T, d *Detector, rs ...usage.Rollup) []Finding {
	t.Helper()
	fs, err := d.Observe(context.Background(), rs)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func TestSensitiveCrawlIsHigh(t *testing.T) {
	d, _ := detector(t, Config{Sensitivity: salesTiers().Lookup})
	if fs := office(t, d, alice, t0, 21); len(fs) != 0 {
		t.Fatalf("training: %+v", fs)
	}
	// 同じ回線・同じブラウザ（盗まれたセッション）で、いつもの操作に混ぜて重要な API を順に呼ぶ
	at := t0.AddDate(0, 0, 21).Add(10 * time.Hour)
	rs := []usage.Rollup{roll(alice, at, "GET /v1/deals", chrome, home, 40, 0)}
	for _, op := range sensitiveOps {
		rs = append(rs, roll(alice, at, op, chrome, home, 5, 0))
	}
	fs := observe(t, d, rs...)
	if len(fs) != 1 || fs[0].Level != High {
		t.Fatalf("got %+v", fs)
	}
	for _, r := range []string{ReasonSensitiveShift, ReasonSensitiveBreadth} {
		if !slices.Contains(fs[0].Reasons, r) {
			t.Fatalf("%s missing in %v", r, fs[0].Reasons)
		}
	}
	if !slices.Contains(fs[0].New, "sensitive sales GET /v1/export") {
		t.Fatalf("new: %v", fs[0].New)
	}
}

func TestSensitiveWithoutTiersIsQuiet(t *testing.T) {
	d, _ := detector(t, Config{})
	office(t, d, alice, t0, 21)
	at := t0.AddDate(0, 0, 21).Add(10 * time.Hour)
	rs := []usage.Rollup{roll(alice, at, "GET /v1/deals", chrome, home, 40, 0)}
	for _, op := range sensitiveOps {
		rs = append(rs, roll(alice, at, op, chrome, home, 5, 0))
	}
	for _, f := range observe(t, d, rs...) {
		for _, r := range f.Reasons {
			if r == ReasonSensitiveShift || r == ReasonSensitiveBreadth {
				t.Fatalf("got %v without tiers", f.Reasons)
			}
		}
	}
}

func TestAuditorIsQuiet(t *testing.T) {
	d, _ := detector(t, Config{Sensitivity: salesTiers().Lookup})
	// 監査担当：ふだんから重要な API を広く呼ぶ
	work := func(at time.Time) []usage.Rollup {
		rs := []usage.Rollup{roll(alice, at, "GET /v1/deals", chrome, home, 10, 0)}
		for _, op := range sensitiveOps {
			rs = append(rs, roll(alice, at, op, chrome, home, 4, 0))
		}
		return rs
	}
	for day := range 28 {
		for h := 9; h < 18; h++ {
			at := t0.AddDate(0, 0, day).Add(time.Duration(h) * time.Hour)
			if wd := at.Weekday(); wd == time.Saturday || wd == time.Sunday {
				continue
			}
			if fs := observe(t, d, work(at)...); len(fs) != 0 && day >= 7 {
				t.Fatalf("day %d: %+v", day, fs)
			}
		}
	}
}

func TestSensitiveProbing(t *testing.T) {
	d, _ := detector(t, Config{Sensitivity: salesTiers().Lookup})
	office(t, d, alice, t0, 21)
	at := t0.AddDate(0, 0, 21).Add(10 * time.Hour)
	rs := []usage.Rollup{roll(alice, at, "GET /v1/deals", chrome, home, 40, 0)}
	for _, op := range sensitiveOps[:4] {
		rs = append(rs, roll(alice, at, op, chrome, home, 0, 4))
	}
	fs := observe(t, d, rs...)
	if len(fs) != 1 || !slices.Contains(fs[0].Reasons, ReasonSensitiveProbing) || fs[0].Level < Medium {
		t.Fatalf("got %+v", fs)
	}
	if !slices.Contains(fs[0].New, "denied sales GET /v1/customers") {
		t.Fatalf("new: %v", fs[0].New)
	}
}

func TestUndeclaredAndMissing(t *testing.T) {
	cat := salesTiers()
	d, _ := detector(t, Config{Sensitivity: cat.Lookup})
	at := t0.Add(10 * time.Hour)
	observe(t, d, roll(alice, at, "GET /v1/deals", chrome, home, 3, 0), roll(alice, at, "GET /v1/new", chrome, home, 2, 1))
	if got := d.Undeclared(); len(got) != 1 || got["sales GET /v1/new"] != 3 {
		t.Fatalf("got %v", got)
	}
	if got := cat["sales"].Missing([]string{"GET /v1/deals", "GET /v1/new", "DELETE /v1/deals/{id}", "GET /v1/new"}); !slices.Equal(got, []string{"DELETE /v1/deals/{id}", "GET /v1/new"}) {
		t.Fatalf("got %v", got)
	}
	if _, ok := cat.Lookup("other", "GET /v1/deals"); ok {
		t.Fatal("another service should not match")
	}
}

func TestTierText(t *testing.T) {
	var decl Tiers
	if err := json.Unmarshal([]byte(`{"GET /v1/export":"restricted","GET /v1/me":"public"}`), &decl); err != nil {
		t.Fatal(err)
	}
	if decl["GET /v1/export"] != TierRestricted || decl["GET /v1/me"] != TierPublic {
		t.Fatalf("got %v", decl)
	}
	if err := json.Unmarshal([]byte(`{"x":"secret"}`), &decl); err == nil {
		t.Fatal("an unknown tier should be refused")
	}
	b, _ := json.Marshal(Tiers{"a": TierConfidential})
	if string(b) != `{"a":"confidential"}` {
		t.Fatalf("got %s", b)
	}
	if fmt.Sprint(Tier(9)) != "tier(9)" {
		t.Fatal(Tier(9).String())
	}
}

func TestDirStore(t *testing.T) {
	ctx := context.Background()
	s := DirStore{Dir: t.TempDir() + "/profiles"}
	if b, err := s.Load(ctx, "a:user:usr_1"); b != nil || err != nil {
		t.Fatalf("%v %v", b, err)
	}
	if err := s.Save(ctx, "a:user:usr_1", []byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	s.Save(ctx, "a:user:usr_1", []byte{4})
	if b, _ := s.Load(ctx, "a:user:usr_1"); !slices.Equal(b, []byte{4}) {
		t.Fatalf("got %v", b)
	}
	if err := s.Delete(ctx, "a:user:usr_1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, "a:user:usr_1"); err != nil {
		t.Fatal(err)
	}
	// 検知で使える
	d, err := New(s, []byte("0123456789abcdef"), Config{})
	if err != nil {
		t.Fatal(err)
	}
	office(t, d, alice, t0, 3)
	if b, _ := s.Load(ctx, actorKey(alice)); len(b) == 0 {
		t.Fatal("the profile should be saved")
	}
}
