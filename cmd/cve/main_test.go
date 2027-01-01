package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

// fake は、版と公開からの日数、脆弱性（OSV の JSON）で決まる source。
type fake struct {
	ages map[string]int
	osv  []string
}

func (f fake) vulnerable(_ context.Context, d []dep) ([]dep, error) { return d, nil }

func (f fake) advisories(context.Context, string, string) ([]advisory, error) {
	var out []advisory
	for _, s := range f.osv {
		var a advisory
		if err := json.Unmarshal([]byte(s), &a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

func (f fake) releases(context.Context, string, string) ([]string, error) {
	var out []string
	for v := range f.ages {
		out = append(out, v)
	}
	return out, nil
}

func (f fake) published(_ context.Context, _, _, v string) (time.Time, error) {
	return now.AddDate(0, 0, -f.ages[v]), nil
}

func osv(id, events string) string {
	return `{"id":"` + id + `","database_specific":{"severity":"HIGH"},"affected":[{"package":{"ecosystem":"Go","name":"m"},"ranges":[{"type":"SEMVER","events":[` + events + `]}]}]}`
}

func TestDecide(t *testing.T) {
	old := `{"introduced":"0"},{"fixed":"1.2.0"}`
	recent := `{"introduced":"1.1.0"},{"fixed":"1.2.0"}`
	for name, c := range map[string]struct {
		src            fake
		ignored        map[string]bool
		action, target string
		other          string
	}{
		"直した版が古ければ上げる":                {fake{map[string]int{"v1.0.0": 90, "v1.1.0": 60, "v1.2.0": 30, "v1.3.0": 20}, []string{osv("A", old)}}, nil, actionUp, "v1.2.0", ""},
		"直した版が新しすぎれば、次に近い待った版は無いので急ぎ": {fake{map[string]int{"v1.0.0": 90, "v1.1.0": 60, "v1.2.0": 2}, []string{osv("A", old)}}, nil, actionUpSoon, "v1.2.0", ""},
		"最近入った脆弱性で、直した版が新しすぎれば下げる":    {fake{map[string]int{"v1.0.0": 90, "v1.0.5": 70, "v1.1.0": 60, "v1.2.0": 2}, []string{osv("A", recent)}}, nil, actionDown, "v1.0.5", "急ぎで上げる v1.2.0"},
		"両方あれば上げ、下げる先も見せる":            {fake{map[string]int{"v1.0.5": 70, "v1.1.0": 60, "v1.2.0": 7}, []string{osv("A", recent)}}, nil, actionUp, "v1.2.0", "下げる v1.0.5"},
		"直した版が無く、下げる先も無い":             {fake{map[string]int{"v1.0.0": 90, "v1.1.0": 60}, []string{osv("A", `{"introduced":"0"}`)}}, nil, actionNone, "", ""},
		"上げた先にも別の脆弱性があれば飛ばす":          {fake{map[string]int{"v1.1.0": 60, "v1.2.0": 30, "v1.2.1": 20}, []string{osv("A", old), osv("B", `{"introduced":"1.2.0"},{"fixed":"1.2.1"}`)}}, nil, actionUp, "v1.2.1", ""},
		"メジャー版をまたいでは下げない":             {fake{map[string]int{"v0.9.0": 90, "v1.1.0": 60}, []string{osv("A", `{"introduced":"1.0.0"}`)}}, nil, actionNone, "", ""},
		"プレリリースは選ばない":                 {fake{map[string]int{"v1.1.0": 60, "v1.2.0-rc.1": 30, "v1.2.0": 1}, []string{osv("A", old)}}, nil, actionUpSoon, "v1.2.0", ""},
	} {
		t.Run(name, func(t *testing.T) {
			r, err := decide(t.Context(), c.src, dep{ecosystem: ecoGo, name: "m", version: "v1.1.0"}, c.ignored, now, 7*24*time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			if r.action != c.action || r.target != c.target || r.other != c.other || len(r.found) != 1 {
				t.Errorf("got %+v", r)
			}
		})
	}
}

func TestDecideIgnored(t *testing.T) {
	src := fake{map[string]int{"v1.1.0": 60}, []string{
		`{"id":"GO-1","aliases":["CVE-1"],"affected":[{"package":{"ecosystem":"Go","name":"m"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`,
		`{"id":"W","withdrawn":"2026-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"Go","name":"m"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`,
	}}
	r, err := decide(t.Context(), src, dep{ecosystem: ecoGo, name: "m", version: "v1.1.0"}, map[string]bool{"CVE-1": true}, now, 0)
	if err != nil || len(r.found) != 0 {
		t.Errorf("別名での除外と取り下げが効いていない: %+v %v", r, err)
	}
}

func TestDescribeMergesAliases(t *testing.T) {
	d := dep{ecosystem: ecoGo, name: "m", version: "v1.0.0"}
	advs, _ := fake{osv: []string{
		`{"id":"GO-1","aliases":["CVE-1","GHSA-x"],"affected":[{"package":{"ecosystem":"Go","name":"m"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`,
		`{"id":"GHSA-x","aliases":["CVE-1"],"database_specific":{"severity":"high"},"affected":[{"package":{"ecosystem":"Go","name":"m"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`,
	}}.advisories(t.Context(), "", "")
	if got := describe(d, advs); !slices.Equal(got, []string{"CVE-1（HIGH）"}) {
		t.Errorf("got %v", got)
	}
}

func TestInRange(t *testing.T) {
	two := []event{{Fixed: "2.1.0"}, {Introduced: "2.0.0"}, {Fixed: "1.5.0"}, {Introduced: "0"}}
	for v, want := range map[string]bool{"v1.4.9": true, "1.5.0": false, "1.9.0": false, "2.0.0": true, "2.1.0": false, "v1.5.0-0.20260101000000-abcdefabcdef": true} {
		if inRange(two, v) != want {
			t.Errorf("%s: want %v", v, want)
		}
	}
	last := []event{{Introduced: "1.0.0"}, {LastAffected: "1.2.0"}}
	for v, want := range map[string]bool{"0.9.0": false, "1.2.0": true, "1.2.1": false} {
		if inRange(last, v) != want {
			t.Errorf("last_affected %s: want %v", v, want)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	order := []string{"?", "0.9.0", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "v1.0.0+incompatible", "1.10.0"}
	for i := range len(order) - 1 {
		if compareVersions(order[i], order[i+1]) >= 0 || compareVersions(order[i+1], order[i]) <= 0 {
			t.Errorf("%s < %s になっていない", order[i], order[i+1])
		}
	}
}

func TestRun(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module x\n\ngo 1.26\n\nrequire (\n\tm v1.1.0\n\tlocal v1.0.0 // indirect\n)\n\nreplace local => ./local\n")
	write("sub/go.mod", "module y\n\ngo 1.26\n\nrequire m v1.1.0\n")
	write("node_modules/z/go.mod", "こわれた go.mod")
	write("web/package-lock.json", `{"lockfileVersion":3,"packages":{"":{"version":"1.0.0"},"node_modules/a":{"version":"1.0.0"},"node_modules/a/node_modules/@s/b":{"version":"2.0.0"},"node_modules/c":{"link":true}}}`)
	deps, err := findDeps(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, d := range deps {
		names = append(names, d.name+"@"+d.version)
	}
	if !slices.Equal(names, []string{"m@v1.1.0", "@s/b@2.0.0", "a@1.0.0"}) || len(deps[0].files) != 2 {
		t.Fatalf("got %+v", deps)
	}

	src := fake{map[string]int{"v1.1.0": 60, "v1.2.0": 30}, []string{osv("CVE-2027-1", `{"introduced":"0"},{"fixed":"1.2.0"}`)}}
	ignore := filepath.Join(dir, ".cve-ignore")
	args := []string{"-dir", dir, "-ignore", ignore, "-annotate"}
	var out bytes.Buffer
	if err := run(t.Context(), args, &out, src, now); err == nil || !strings.Contains(out.String(), "::error::上げる: m v1.1.0 -> v1.2.0（CVE-2027-1（HIGH））") {
		t.Errorf("err=%v\n%s", err, out.String())
	}
	for s, ok := range map[string]bool{
		"# 理由\nCVE-2027-1 2027-01-01 呼んでいない\n": true,
		"CVE-2027-1 2026-12-31 期限切れ\n":         false,
		"CVE-2027-1 2027-01-01\n":              false,
	} {
		write(".cve-ignore", s)
		if err := run(t.Context(), args, &bytes.Buffer{}, src, now); (err == nil) != ok {
			t.Errorf("%q: err=%v", s, err)
		}
	}
}
