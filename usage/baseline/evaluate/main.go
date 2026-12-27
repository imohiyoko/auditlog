// Command evaluate は、合成した利用者のデータで usage/baseline の検知を測る。
//
// 実際のサービスのデータではない。よくある使い方（会社の PC、スマートフォン、監査担当、サービスアカウント、夜間のバッチ）と、
// 普段と違うが正当な出来事（出張、端末の買い替え、忙しい日、回線の乗り換え、頼まれた調べもので重要な API を使う）、攻撃（盗まれたトークン、端末からの持ち出し、
// 権限の探り、サービスアカウントの鍵の盗難、住宅用プロキシ、重要な API を順に探る動き）を乱数で作り、見逃し・誤検知・大きさ・速さ・SIEM に送る量を出す。
// 同じ -seed なら、処理の速さ以外は同じ結果になる。
//
//	go run ./usage/baseline/evaluate -users 2000 -seed 1
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"os"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/imohiyoko/imohiyoko-go/audit"
	"github.com/imohiyoko/imohiyoko-go/usage"
	"github.com/imohiyoko/imohiyoko-go/usage/baseline"
)

func main() {
	users := flag.Int("users", 2000, "合成する利用者の数")
	train := flag.Int("train", 4, "いつもの値を育てる週の数")
	test := flag.Int("test", 2, "測る週の数")
	seed := flag.Uint64("seed", 1, "乱数の種")
	attackRate := flag.Float64("attack", 0.05, "測る週に攻撃を受ける利用者の割合")
	benignRate := flag.Float64("benign", 0.10, "測る週に正当な変化（出張など）がある人の割合")
	jsonOut := flag.Bool("json", false, "結果を JSON で出す")
	useTiers := flag.Bool("tiers", true, "API の重要度を使う")
	useRoles := flag.Bool("roles", true, "使い始めに比べるグループを役割（監査担当など）で分ける")
	joinRate := flag.Float64("join", 0, "測る週から使い始める人の割合（使い始めの比べ方を測る）")
	flag.Parse()
	res := run(*users, *train, *test, *seed, *attackRate, *benignRate, *joinRate, *useTiers, *useRoles)
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(res)
		return
	}
	res.markdown(os.Stdout)
}

type kindResult struct {
	Kind     string  `json:"kind"`
	Attacks  int     `json:"attacks"`
	Detected int     `json:"detected"`
	Rate     float64 `json:"rate"`
	// MedianHours は攻撃が始まってから最初に MEDIUM 以上を知らせるまでの時間（中央値。枠の終わりで数えるので 1 以上）。
	MedianHours float64 `json:"median_hours"`
}

type result struct {
	Users, TrainWeeks, TestWeeks int
	Seed                         uint64
	Tiers, Roles                 bool
	Attacks                      []kindResult
	// 誤検知：攻撃を受けていない人の、測る週の MEDIUM 以上の知らせ。
	FalsePositives    int
	ActiveUserDays    int
	FPPer1000UserDays float64
	FPByBenign        map[string]int
	BenignUsers       map[string]int
	FPByPersona       map[string]int
	Personas          map[string]int
	// 測る週から使い始めた人の数と、その人たちの誤検知（使い方ごと）
	Newcomers                map[string]int
	FPByNewcomer             map[string]int
	LowFindings              int
	FindingsDuringTraining   int
	CollisionMisses          int
	Rollups                  int
	ObserveSeconds           float64
	RollupsPerSecond         float64
	ProfileRows              int
	ProfileBytesAvg          float64
	ProfileBytesMax          int
	JSONBytesPerUserMonth    float64
	OCSFBytesPerUserMonth    float64
	FindingBytesPerUserMonth float64
	NaiveScanRecords         int64
	TargetedScanRecords      int64
	GoVersion, Machine       string
}

func run(n, trainWeeks, testWeeks int, seed uint64, attackRate, benignRate, joinRate float64, useTiers, useRoles bool) result {
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	us := make([]*user, n)
	for i := range us {
		us[i] = newUser(r, i)
	}
	start := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC) // 月曜
	testStart := start.AddDate(0, 0, 7*trainWeeks)
	testHours := 24 * 7 * testWeeks
	plan(r, us, testStart, testHours, attackRate, benignRate, joinRate)
	byActor := map[audit.Actor]*user{}
	for _, u := range us {
		byActor[u.actor] = u
	}

	store := &baseline.MemoryStore{}
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(r.Uint32())
	}
	cfg := baseline.Config{}
	if useTiers {
		cfg.Sensitivity = tiers().Lookup
	}
	if useRoles {
		cfg.Group = func(a audit.Actor, org, client string) string {
			if u := byActor[a]; u != nil && u.role != "member" {
				return org + "|" + a.Type + "|" + u.role
			}
			return org + "|" + a.Type + "|" + client
		}
	}
	d, err := baseline.New(store, key, cfg)
	if err != nil {
		panic(err)
	}
	res := result{Users: n, TrainWeeks: trainWeeks, TestWeeks: testWeeks, Seed: seed, Tiers: useTiers, Roles: useRoles,
		FPByBenign: map[string]int{}, BenignUsers: map[string]int{}, FPByPersona: map[string]int{}, Personas: map[string]int{},
		Newcomers: map[string]int{}, FPByNewcomer: map[string]int{},
		GoVersion: runtime.Version(), Machine: fmt.Sprintf("%s/%s, %d CPU", runtime.GOOS, runtime.GOARCH, runtime.NumCPU())}
	for _, u := range us {
		res.Personas[u.kind.String()]++
		if !u.joinAt.IsZero() {
			res.Newcomers[u.kind.String()]++
		}
		if u.benign.kind != noBenign {
			res.BenignUsers[u.benign.kind.String()]++
		}
	}
	var jsonW, ocsfW countWriter
	jsonSink, ocsfSink := usage.NewWriter(&jsonW), usage.NewOCSFWriter(&ocsfW)
	var findingBytes int
	history := map[audit.Actor][]int{} // 主体ごとの、まとめの件数（時間ごと。素朴な検索の見積もりに使う）
	exact := newExact()                // 衝突の影響を見るための、ハッシュを使わない厳密なネットワークの割合
	ctx := context.Background()
	total := trainWeeks*7*24 + testHours
	var observe time.Duration

	for h := range total {
		t := start.Add(time.Duration(h) * time.Hour)
		inTest := !t.Before(testStart)
		var batch []usage.Rollup
		attackingNow := map[audit.Actor]bool{}
		for _, u := range us {
			rs, attacking := u.hour(r, t)
			if attacking {
				attackingNow[u.actor] = true
			}
			if len(rs) > 0 {
				batch = append(batch, rs...)
				history[u.actor] = append(history[u.actor], len(rs))
			} else {
				history[u.actor] = append(history[u.actor], 0)
			}
		}
		usage.SortRollups(batch)
		t0 := time.Now()
		fs, err := d.Observe(ctx, batch)
		observe += time.Since(t0)
		if err != nil {
			panic(err)
		}
		res.Rollups += len(batch)
		if inTest {
			jsonSink.WriteRollups(ctx, batch)
			ocsfSink.WriteRollups(ctx, batch)
		}
		flagged := map[audit.Actor]baseline.Finding{}
		for _, f := range fs {
			flagged[f.Actor] = f
			if !inTest {
				if f.Level >= baseline.Medium {
					res.FindingsDuringTraining++
				}
				continue
			}
			b, _ := json.Marshal(baseline.OCSF(f))
			findingBytes += len(b) + 1
			if f.Level < baseline.Medium {
				res.LowFindings++
				continue
			}
			u := byActor[f.Actor]
			res.TargetedScanRecords += int64(sumLast(history[f.Actor], 7*24))
			if attackingNow[f.Actor] {
				if u.attack.detected.IsZero() {
					u.attack.detected = f.End
				}
				continue
			}
			if u.attack != nil && !f.End.Before(u.attack.start) && f.End.Before(u.attack.start.Add(time.Duration(u.attack.hours+1)*time.Hour)) {
				continue // 攻撃の直後の枠（攻撃の続き）
			}
			res.FalsePositives++
			k := "none"
			if u.benign.kind != noBenign && !f.End.Before(u.benignAt) {
				k = u.benign.kind.String()
			}
			res.FPByBenign[k]++
			res.FPByPersona[u.kind.String()]++
			if !u.joinAt.IsZero() {
				res.FPByNewcomer[u.kind.String()]++
			}
		}
		// 衝突による見逃しの候補：攻撃の最初の枠で、新しいネットワークが枠の 2 割・20 回以上を占め、厳密に数えれば
		// いつもの割合が 1% 未満だったのに、その攻撃をまだ一度も知らせていないもの（入れ物が重なったか、使い始めで比べなかったか）
		netCalls, allCalls := map[audit.Actor]float64{}, map[audit.Actor]float64{}
		for _, rr := range batch {
			if u := byActor[rr.Actor]; attackingNow[rr.Actor] && rr.Network.ID == u.attack.net.ID {
				netCalls[rr.Actor] += float64(rr.Calls())
			}
			allCalls[rr.Actor] += float64(rr.Calls())
		}
		for a := range attackingNow {
			u := byActor[a]
			if !inTest || !t.Equal(u.attack.start) || u.attack.net.ID == "" || !u.attack.detected.IsZero() {
				continue
			}
			if netCalls[a] >= 20 && netCalls[a]/allCalls[a] >= 0.2 && exact.rare(a, u.attack.net.ID) {
				res.CollisionMisses++
			}
		}
		for _, rr := range batch {
			if !attackingNow[rr.Actor] {
				exact.add(rr.Actor, rr.Network.ID, float64(rr.Calls()), t)
			}
		}
		// 素朴な方式：まとめが届くたびに、その人の 30 日分を検索する
		if inTest {
			for _, rows := range history {
				if rows[len(rows)-1] > 0 {
					res.NaiveScanRecords += int64(sumLast(rows, 30*24))
				}
			}
		}
	}

	// 測る週に使った人の日数
	days := map[audit.Actor]map[int64]bool{}
	for a, rows := range history {
		for i := trainWeeks * 7 * 24; i < len(rows); i++ {
			if rows[i] > 0 {
				if days[a] == nil {
					days[a] = map[int64]bool{}
				}
				days[a][int64(i/24)] = true
			}
		}
	}
	for _, m := range days {
		res.ActiveUserDays += len(m)
	}
	if res.ActiveUserDays > 0 {
		res.FPPer1000UserDays = float64(res.FalsePositives) / float64(res.ActiveUserDays) * 1000
	}
	for _, k := range attackKinds {
		kr := kindResult{Kind: k.String()}
		var lat []float64
		for _, u := range us {
			if u.attack == nil || u.attack.kind != k {
				continue
			}
			kr.Attacks++
			if !u.attack.detected.IsZero() {
				kr.Detected++
				lat = append(lat, u.attack.detected.Sub(u.attack.start).Hours())
			}
		}
		if kr.Attacks > 0 {
			kr.Rate = float64(kr.Detected) / float64(kr.Attacks)
		}
		if len(lat) > 0 {
			sort.Float64s(lat)
			kr.MedianHours = lat[len(lat)/2]
		}
		res.Attacks = append(res.Attacks, kr)
	}
	res.ObserveSeconds = observe.Seconds()
	res.RollupsPerSecond = float64(res.Rollups) / observe.Seconds()
	res.ProfileRows = store.Len()
	res.ProfileBytesAvg = float64(store.Bytes()) / float64(store.Len())
	res.ProfileBytesMax = store.MaxBytes()
	userMonths := float64(n) * float64(testHours) / (24 * 30)
	res.JSONBytesPerUserMonth = float64(jsonW.n) / userMonths
	res.OCSFBytesPerUserMonth = float64(ocsfW.n) / userMonths
	res.FindingBytesPerUserMonth = float64(findingBytes) / userMonths
	return res
}

func sumLast(rows []int, n int) int {
	s := 0
	for _, v := range rows[max(0, len(rows)-n):] {
		s += v
	}
	return s
}

type countWriter struct{ n int }

func (w *countWriter) Write(b []byte) (int, error) { w.n += len(b); return len(b), nil }

// exact は、ハッシュを使わずにネットワークごとの割合を同じ半減期で数える（衝突の影響を見るためだけに使う）。
type exact struct {
	m map[audit.Actor]*exactProfile
}

type exactProfile struct {
	t     time.Time
	total float64
	nets  map[string]float64
}

func newExact() *exact { return &exact{m: map[audit.Actor]*exactProfile{}} }

func (e *exact) add(a audit.Actor, net string, w float64, t time.Time) {
	p := e.m[a]
	if p == nil {
		p = &exactProfile{t: t, nets: map[string]float64{}}
		e.m[a] = p
	}
	if t.After(p.t) {
		f := math.Exp2(-t.Sub(p.t).Hours() / (7 * 24))
		p.total *= f
		for k := range p.nets {
			p.nets[k] *= f
		}
		p.t = t
	}
	p.total += w
	p.nets[net] += w
}

func (e *exact) rare(a audit.Actor, net string) bool {
	p := e.m[a]
	return p != nil && p.total > 0 && p.nets[net]/p.total < 0.01
}

func (res result) markdown(w io.Writer) {
	fmt.Fprintf(w, "合成データ：%d 人、育てる %d 週・測る %d 週、seed %d、重要度 %v・役割のグループ %v（%s、%s）\n\n",
		res.Users, res.TrainWeeks, res.TestWeeks, res.Seed, res.Tiers, res.Roles, res.GoVersion, res.Machine)
	fmt.Fprintln(w, "| 攻撃 | 件数 | 見つけた | 割合 | 見つけるまで（中央値、時間） |")
	fmt.Fprintln(w, "| --- | ---: | ---: | ---: | ---: |")
	for _, k := range res.Attacks {
		fmt.Fprintf(w, "| %s | %d | %d | %.0f%% | %.0f |\n", k.Kind, k.Attacks, k.Detected, k.Rate*100, k.MedianHours)
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "- 誤検知（MEDIUM 以上）：%d 件、使った人日 %d、1,000 人日あたり %.2f 件\n", res.FalsePositives, res.ActiveUserDays, res.FPPer1000UserDays)
	keys := make([]string, 0, len(res.FPByBenign))
	for k := range res.FPByBenign {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s %d（%d 人中）", k, res.FPByBenign[k], res.BenignUsers[k]))
	}
	fmt.Fprintf(w, "- 誤検知の内訳：%s\n", strings.Join(parts, "、"))
	keys = keys[:0]
	for k := range res.Personas {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	parts = parts[:0]
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s %d（%d 人中）", k, res.FPByPersona[k], res.Personas[k]))
	}
	fmt.Fprintf(w, "- 誤検知の使い方ごとの内訳：%s\n", strings.Join(parts, "、"))
	if len(res.Newcomers) > 0 {
		parts = parts[:0]
		for _, k := range keys {
			if res.Newcomers[k] > 0 {
				parts = append(parts, fmt.Sprintf("%s %d（%d 人中）", k, res.FPByNewcomer[k], res.Newcomers[k]))
			}
		}
		fmt.Fprintf(w, "- そのうち測る週から使い始めた人：%s\n", strings.Join(parts, "、"))
	}
	fmt.Fprintf(w, "- LOW の知らせ（iam には送らない）：%d 件。育てる週の MEDIUM 以上：%d 件\n", res.LowFindings, res.FindingsDuringTraining)
	fmt.Fprintf(w, "- 衝突か使い始めによる見逃し（厳密に数えれば新しいネットワークだったのに、最初の枠で知らせなかった攻撃）：%d\n", res.CollisionMisses)
	fmt.Fprintf(w, "- まとめ %d 件を %.2f 秒で比べた（%.0f 件/秒、1 コア）\n", res.Rollups, res.ObserveSeconds, res.RollupsPerSecond)
	fmt.Fprintf(w, "- いつもの値：%d 行、平均 %.0f バイト、最大 %d バイト\n", res.ProfileRows, res.ProfileBytesAvg, res.ProfileBytesMax)
	fmt.Fprintf(w, "- SIEM に送る量（1 人 1 か月）：まとめ JSON %.1f KB、OCSF %.1f KB、知らせ %.2f KB\n", res.JSONBytesPerUserMonth/1024, res.OCSFBytesPerUserMonth/1024, res.FindingBytesPerUserMonth/1024)
	fmt.Fprintf(w, "- 検索で読むまとめの件数（測る週）：届くたびに 30 日分を検索 %d 件、知らせた人の 7 日分だけ %d 件\n", res.NaiveScanRecords, res.TargetedScanRecords)
}
