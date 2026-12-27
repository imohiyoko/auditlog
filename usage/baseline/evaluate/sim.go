package main

import (
	"math"
	"math/rand/v2"
	"time"

	"github.com/imohiyoko/imohiyoko-go/audit"
	"github.com/imohiyoko/imohiyoko-go/usage"
	"github.com/imohiyoko/imohiyoko-go/usage/baseline"
)

// 合成の利用者と出来事。数字は実際のサービスで測ったものではなく、よくある使い方を真似た仮のもの。

var (
	carriers = []usage.Network{{ID: "as2516", ASN: 2516, Org: "KDDI"}, {ID: "as9605", ASN: 9605, Org: "NTT DOCOMO"},
		{ID: "as17676", ASN: 17676, Org: "SoftBank"}, {ID: "as138384", ASN: 138384, Org: "Rakuten Mobile"}}
	homes = []usage.Network{{ID: "as4713", ASN: 4713, Org: "NTT OCN"}, {ID: "as2527", ASN: 2527, Org: "So-net"},
		{ID: "as17511", ASN: 17511, Org: "OPTAGE"}, {ID: "as2519", ASN: 2519, Org: "ARTERIA"}, {ID: "as9824", ASN: 9824, Org: "JCOM"},
		{ID: "as7679", ASN: 7679, Org: "QTnet"}, {ID: "as10010", ASN: 10010, Org: "TOKAI"}, {ID: "as4685", ASN: 4685, Org: "ASAHI Net"}}
	offices = []usage.Network{{ID: "as64512", ASN: 64512, Org: "Office A"}, {ID: "as64513", ASN: 64513, Org: "Office B"},
		{ID: "as64514", ASN: 64514, Org: "Office C"}}
	clouds = []usage.Network{{ID: "as16509", ASN: 16509, Org: "Amazon"}, {ID: "as15169", ASN: 15169, Org: "Google"},
		{ID: "as8075", ASN: 8075, Org: "Microsoft"}}
	vpses = []usage.Network{{ID: "as14061", ASN: 14061, Org: "DigitalOcean"}, {ID: "as24940", ASN: 24940, Org: "Hetzner"},
		{ID: "as16276", ASN: 16276, Org: "OVH"}, {ID: "as63949", ASN: 63949, Org: "Akamai Linode"}, {ID: "as20473", ASN: 20473, Org: "Vultr"}}
	hotels    = []usage.Network{{ID: "as2914", ASN: 2914, Org: "NTT America"}, {ID: "as3320", ASN: 3320, Org: "Deutsche Telekom"}, {ID: "as7922", ASN: 7922, Org: "Comcast"}}
	desktops  = []string{"browser/chrome/windows", "browser/edge/windows", "browser/chrome/macos", "browser/safari/macos", "browser/firefox/linux"}
	phones    = []string{"browser/safari/ios", "browser/chrome/android", "other/salesapp"}
	libraries = []string{"lib/go", "lib/python-requests", "lib/okhttp", "lib/axios"}
	tools     = []string{"cli/curl", "lib/python-requests", "tool/postman"}
	ops       = []string{"GET /v1/deals", "GET /v1/deals/{id}", "POST /v1/deals", "PATCH /v1/deals/{id}", "GET /v1/contacts",
		"GET /v1/contacts/{id}", "POST /v1/notes", "GET /v1/reports", "GET /v1/quotes", "POST /v1/quotes"}
	adminOps = []string{"DELETE /v1/admin/users/{id}", "POST /v1/admin/roles", "GET /v1/admin/audit"}
	exportOp = "GET /v1/export"
	// sensOps はふだんの利用者は使わない重要な API（攻撃者が順に探るもの）。
	sensOps = []string{"GET /v1/customers/{id}/pii", "GET /v1/contracts/{id}", "GET /v1/invoices", "GET /v1/payroll",
		"GET /v1/members", "GET /v1/members/{id}", "GET /v1/settlements", "GET /v1/audit-log", "GET /v1/api-keys", exportOp}
	orgs     = []string{"org_a", "org_b", "org_c", "org_d", "org_e"}
	services = []string{"sales", "billing"}
)

// tiers は合成のサービスの重要度の宣言（sales と billing で同じ）。連絡先はふだんの利用者も使う confidential。
func tiers() baseline.Catalog {
	t := baseline.Tiers{}
	for _, op := range ops {
		t[op] = baseline.TierInternal
	}
	t["GET /v1/contacts"] = baseline.TierConfidential
	t["GET /v1/contacts/{id}"] = baseline.TierConfidential
	for _, op := range sensOps {
		t[op] = baseline.TierConfidential
	}
	for _, op := range append([]string{exportOp, "GET /v1/audit-log", "GET /v1/api-keys"}, adminOps...) {
		t[op] = baseline.TierRestricted
	}
	c := baseline.Catalog{}
	for _, s := range services {
		c[s] = t
	}
	return c
}

type persona int

const (
	office persona = iota
	mobile
	agentSteady
	agentBatch
	auditor // 監査担当：ふだんから重要な API を広く使う
)

func (p persona) String() string {
	return [...]string{"office", "mobile", "agent", "batch", "auditor"}[p]
}

// user は 1 人の合成の利用者。
type user struct {
	actor   audit.Actor
	org     string
	client  string
	kind    persona
	uas     []string        // 使う UA の種類
	nets    []usage.Network // 使うネットワーク
	netW    []float64
	ops     []string
	opW     []float64
	rate    float64 // 動いている 1 時間の平均の回数
	tz      int     // UTC からの時差（時間）
	service string
	role    string    // 使い始めに比べるグループの役割（Config.Group）
	joinAt  time.Time // 使い始めた時刻（ゼロなら最初から）
	// 出来事
	benign   benign
	benignAt time.Time
	attack   *attack
	activeP  float64
}

type benignKind int

const (
	noBenign benignKind = iota
	travel
	newDevice
	busyDay
	ispChange
	sensitiveTask // ふだん使わない重要な API を 2 つ、1 日だけ使う（頼まれた調べものなど）
)

func (b benignKind) String() string {
	return [...]string{"none", "travel", "new_device", "busy_day", "isp_change", "sensitive_task"}[b]
}

type benign struct {
	kind benignKind
	net  usage.Network
	ua   string
	ops  []string
}

type attackKind int

const (
	stolenSameUA       attackKind = iota // VPS から、本人と同じ UA の種類で（Cookie やトークンを盗んで、UA も写した）
	stolenTool                           // VPS から、curl や Python で
	exfilSameNet                         // 本人の端末・回線から、新しい操作を大量に（端末のマルウェア、内部不正）
	probing                              // 権限の無い操作を試す（失敗が続く）
	agentKeyStolen                       // サービスアカウントの鍵を盗んで、別のネットワークから
	residentialProxy                     // 本人と同じ事業者の回線（住宅用プロキシ）から、同じ UA の種類で、普段どおりの量
	sensitiveCrawl                       // 本人の端末・回線・UA のまま、重要な API を 1 時間に 6〜9 種類、少しずつ順に呼ぶ
	sensitiveCrawlSlow                   // 同じく、ただし 1 時間に 2 種類ずつ、12 時間かけて
)

var attackKinds = []attackKind{stolenSameUA, stolenTool, exfilSameNet, probing, agentKeyStolen, residentialProxy, sensitiveCrawl, sensitiveCrawlSlow}

func (a attackKind) String() string {
	return [...]string{"stolen_token_same_ua", "stolen_token_tool", "exfil_same_network", "permission_probing", "agent_key_stolen", "residential_proxy_same_ua",
		"sensitive_crawl", "sensitive_crawl_slow"}[a]
}

type attack struct {
	kind     attackKind
	start    time.Time
	hours    int
	net      usage.Network
	ua       string
	detected time.Time
}

func pick[T any](r *rand.Rand, xs []T) T { return xs[r.IntN(len(xs))] }

func zipf(n int) []float64 {
	w := make([]float64, n)
	for i := range w {
		w[i] = 1 / float64(i+1)
	}
	return w
}

func choose(r *rand.Rand, w []float64) int {
	t := 0.0
	for _, v := range w {
		t += v
	}
	x := r.Float64() * t
	for i, v := range w {
		if x < v {
			return i
		}
		x -= v
	}
	return len(w) - 1
}

func poisson(r *rand.Rand, lambda float64) uint64 {
	if lambda > 50 { // 正規分布で近似
		v := lambda + math.Sqrt(lambda)*r.NormFloat64()
		if v < 0 {
			return 0
		}
		return uint64(v + 0.5)
	}
	l, k, p := math.Exp(-lambda), 0, 1.0
	for {
		p *= r.Float64()
		if p <= l {
			return uint64(k)
		}
		k++
	}
}

func newUser(r *rand.Rand, i int) *user {
	u := &user{org: pick(r, orgs), service: pick(r, services)}
	x := r.Float64()
	switch {
	case x < 0.56:
		u.kind = office
	case x < 0.60:
		u.kind = auditor
	case x < 0.80:
		u.kind = mobile
	case x < 0.95:
		u.kind = agentSteady
	default:
		u.kind = agentBatch
	}
	u.tz = 9
	if r.Float64() < 0.2 {
		u.tz = pick(r, []int{0, 1, -5, -8, 8})
	}
	nops := 2 + r.IntN(5)
	perm := r.Perm(len(ops))
	for _, j := range perm[:nops] {
		u.ops = append(u.ops, ops[j])
	}
	u.opW = zipf(nops)
	u.role = "member"
	switch u.kind {
	case auditor:
		u.actor = audit.Actor{Type: audit.ActorUser, ID: "usr_" + itoa(i)}
		u.client = "cli_web"
		u.role = "auditor"
		u.uas = []string{pick(r, desktops)}
		u.nets = []usage.Network{pick(r, offices), pick(r, homes)}
		u.netW = []float64{0.8, 0.2}
		u.rate = math.Exp(math.Log(30) + 0.6*r.NormFloat64())
		u.activeP = 0.85
		// 重要な API を広く。どれをよく使うかは人による
		sp := r.Perm(len(sensOps))
		for _, j := range sp {
			u.ops = append(u.ops, sensOps[j])
		}
		u.opW = zipf(len(u.ops))
	case office:
		u.actor = audit.Actor{Type: audit.ActorUser, ID: "usr_" + itoa(i)}
		u.client = "cli_web"
		u.uas = []string{pick(r, desktops)}
		u.nets = []usage.Network{pick(r, offices), pick(r, homes)}
		u.netW = []float64{0.7, 0.3}
		u.rate = math.Exp(math.Log(30) + 0.6*r.NormFloat64())
		u.activeP = 0.85
	case mobile:
		u.actor = audit.Actor{Type: audit.ActorUser, ID: "usr_" + itoa(i)}
		u.client = "cli_app"
		u.uas = []string{pick(r, phones)}
		u.nets = []usage.Network{pick(r, carriers), pick(r, homes)}
		u.netW = []float64{0.6, 0.4}
		u.rate = math.Exp(math.Log(12) + 0.6*r.NormFloat64())
		u.activeP = 0.3
	case agentSteady, agentBatch:
		u.actor = audit.Actor{Type: audit.ActorServiceAccount, ID: "sva_" + itoa(i)}
		u.client = "cli_sync"
		u.uas = []string{pick(r, libraries)}
		u.nets = []usage.Network{pick(r, clouds)}
		u.netW = []float64{1}
		u.ops, u.opW = u.ops[:min(2, len(u.ops))], zipf(min(2, len(u.ops)))
		u.rate = math.Exp(math.Log(60) + 0.8*r.NormFloat64())
		if u.kind == agentBatch {
			u.rate *= 30
		}
		u.activeP = 1
	}
	return u
}

func itoa(i int) string {
	const d = "0123456789"
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{d[i%10]}, b...)
		i /= 10
	}
	return string(b)
}

// active は、その時刻にこの人が使うか。
func (u *user) active(r *rand.Rand, t time.Time) bool {
	if t.Before(u.joinAt) {
		return false
	}
	local := t.Add(time.Duration(u.tz) * time.Hour)
	h, wd := local.Hour(), local.Weekday()
	weekend := wd == time.Saturday || wd == time.Sunday
	switch u.kind {
	case office, auditor:
		return !weekend && h >= 9 && h < 18 && r.Float64() < u.activeP
	case mobile:
		return h >= 7 && h < 24 && r.Float64() < u.activeP
	case agentSteady:
		return true
	case agentBatch:
		return h >= 2 && h < 4
	}
	return false
}

// hour は、その人のその時刻のまとめを作る（攻撃と出来事を混ぜる）。攻撃の分は attackCalls で返す。
func (u *user) hour(r *rand.Rand, t time.Time) (rs []usage.Rollup, attacking bool) {
	add := func(op, ua string, n usage.Network, ok, fail uint64) {
		if ok+fail == 0 {
			return
		}
		rs = append(rs, usage.Rollup{Version: 1, Type: usage.Type, Service: u.service, Start: t, End: t.Add(time.Hour),
			Actor: u.actor, OrgID: u.org, ClientID: u.client, Operation: op, UAClass: ua, Network: n, Success: ok, Failure: fail})
	}
	if u.active(r, t) {
		rate := u.rate
		nets, netW, uas := u.nets, u.netW, u.uas
		b := u.benign
		inBenign := b.kind != noBenign && !t.Before(u.benignAt)
		switch {
		case inBenign && b.kind == travel && t.Before(u.benignAt.Add(48*time.Hour)):
			nets, netW = []usage.Network{b.net}, []float64{1}
		case inBenign && b.kind == busyDay && t.Before(u.benignAt.Add(24*time.Hour)):
			rate *= 3
		case inBenign && b.kind == newDevice:
			uas = []string{b.ua}
		case inBenign && b.kind == ispChange:
			nets = append([]usage.Network{}, nets...)
			nets[len(nets)-1] = b.net
		}
		n := poisson(r, rate)
		// 1 時間の中でも、いくつかの組み合わせに分かれる
		parts := map[[3]int]uint64{}
		for range min(n, 200) {
			parts[[3]int{choose(r, u.opW), choose(r, netW), r.IntN(len(uas))}]++
		}
		scale := float64(n) / float64(max(min(n, 200), 1))
		for k, c := range parts {
			add(u.ops[k[0]], uas[k[2]], nets[k[1]], uint64(float64(c)*scale+0.5), 0)
		}
		if inBenign && b.kind == sensitiveTask && t.Before(u.benignAt.Add(24*time.Hour)) {
			for _, op := range b.ops {
				add(op, uas[0], nets[0], poisson(r, 8), 0)
			}
		}
	}
	if a := u.attack; a != nil && !t.Before(a.start) && t.Before(a.start.Add(time.Duration(a.hours)*time.Hour)) {
		attacking = true
		switch a.kind {
		case stolenSameUA:
			add(u.ops[0], u.uas[0], a.net, poisson(r, max(u.rate, 20)*1.5), 0)
		case stolenTool:
			add(u.ops[0], a.ua, a.net, poisson(r, 250), 0)
		case exfilSameNet:
			add(exportOp, u.uas[0], u.nets[0], poisson(r, max(u.rate, 20)*20), 0)
		case probing:
			add(pick(r, adminOps), u.uas[0], u.nets[0], poisson(r, 3), poisson(r, 60))
		case agentKeyStolen:
			add(u.ops[0], u.uas[0], a.net, poisson(r, u.rate), 0)
		case residentialProxy:
			add(u.ops[0], u.uas[0], a.net, poisson(r, max(u.rate, 20)), 0)
		case sensitiveCrawl:
			for _, j := range r.Perm(len(sensOps))[:6+r.IntN(4)] {
				add(sensOps[j], u.uas[0], u.nets[0], 1+poisson(r, 4), 0)
			}
		case sensitiveCrawlSlow:
			for _, j := range r.Perm(len(sensOps))[:2] {
				add(sensOps[j], u.uas[0], u.nets[0], 1+poisson(r, 4), 0)
			}
		}
	}
	return rs, attacking
}

// plan は、評価の期間（test の週）に出来事と攻撃を割り当てる。
func plan(r *rand.Rand, us []*user, testStart time.Time, testHours int, attackRate, benignRate, joinRate float64) {
	for _, u := range us {
		if joinRate > 0 && r.Float64() < joinRate { // 測る週から使い始める人（乱数の順を変えないよう、0 なら引かない）
			u.joinAt = testStart
		}
		human := u.kind == office || u.kind == mobile || u.kind == auditor
		if human && r.Float64() < benignRate {
			u.benign.kind = benignKind(1 + r.IntN(5))
			u.benignAt = testStart.Add(time.Duration(r.IntN(testHours-48)) * time.Hour)
			switch u.benign.kind {
			case travel:
				u.benign.net = pick(r, hotels)
			case newDevice:
				for u.benign.ua == "" || u.benign.ua == u.uas[0] {
					u.benign.ua = pick(r, append(desktops[:len(desktops):len(desktops)], phones...))
				}
			case ispChange:
				for u.benign.net.ID == "" || u.benign.net.ID == u.nets[len(u.nets)-1].ID {
					u.benign.net = pick(r, homes)
				}
			case sensitiveTask:
				for _, j := range r.Perm(len(sensOps))[:2] {
					u.benign.ops = append(u.benign.ops, sensOps[j])
				}
			}
		}
		if r.Float64() >= attackRate {
			continue
		}
		var k attackKind
		if human {
			k = pick(r, []attackKind{stolenSameUA, stolenTool, exfilSameNet, probing, residentialProxy, sensitiveCrawl, sensitiveCrawlSlow})
		} else {
			k = agentKeyStolen
		}
		a := &attack{kind: k, hours: 1 + r.IntN(4), start: testStart.Add(time.Duration(r.IntN(testHours-16)) * time.Hour)}
		if k == sensitiveCrawlSlow {
			a.hours = 12
		}
		switch k {
		case stolenSameUA, stolenTool:
			a.net = pick(r, vpses)
			a.ua = pick(r, tools)
		case agentKeyStolen:
			a.net = pick(r, vpses)
		case residentialProxy:
			a.net = u.nets[len(u.nets)-1] // 本人の家と同じ事業者
		}
		u.attack = a
	}
}
