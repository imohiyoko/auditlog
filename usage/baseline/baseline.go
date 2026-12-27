// Package baseline は、usage のまとめを受け取り、主体ごとの「いつもの値」と比べて、使い方の変化を見つける。
//
// いつもの値は 1 人 1 行（約 3 KB）で、組み合わせ（サービス・操作・連携先・UA の種類・ネットワーク）を鍵付きの
// ハッシュで決まった数の入れ物に分け、回数を足していく（Count-Min Sketch と同じ考え方）。古い使い方は半減期で軽くなる。
// 比べるときは、届いたまとめとその人の 1 行だけを読み、過去のログを検索しない。
//
// 入れ物が重なる（衝突する）と、初めての組み合わせが見慣れたものに見え、見逃しになる。誤検知は増えない。
//
// 各サービスが API ごとの重要度（Tier）を宣言すれば、重要な API の割合の上昇、いつもは触らない重要な API を広く触る動き、
// 重要な API での拒否の連続も見る。重要度は費用の重み（Config.Weight）とは別に持つ。
//
// 見つけた結果（Finding）は、OCSF の Detection Finding（SIEM へ）と、OpenID CAEP 1.0 の risk-level-change
// （Shared Signals Framework で iam へ）の形にできる。
package baseline

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/imohiyoko/imohiyoko-go/audit"
	"github.com/imohiyoko/imohiyoko-go/usage"
)

// Level は知らせの強さ。CAEP の risk-level-change の current_level と同じ 3 段。
type Level uint8

const (
	None Level = iota
	Low
	Medium
	High
)

func (l Level) String() string {
	switch l {
	case Low:
		return "LOW"
	case Medium:
		return "MEDIUM"
	case High:
		return "HIGH"
	}
	return "NONE"
}

// 知らせの理由のコード。
const (
	ReasonNewNetwork      = "usage.new_network"       // いつもは使わないネットワークからの呼び出しが、その枠の大きな割合を占めた
	ReasonNewUAClass      = "usage.new_ua_class"      // いつもは使わない UA の種類
	ReasonNewPattern      = "usage.new_pattern"       // いつもは使わない組み合わせ（新しい操作など）
	ReasonMixShift        = "usage.mix_shift"         // 組み合わせの割合がいつもと大きく違う
	ReasonVolumeSpike     = "usage.volume_spike"      // 同じ曜日・時刻のいつもの量より大幅に多い
	ReasonFailureSpike    = "usage.failure_spike"     // 失敗（4xx）の割合が急に増えた
	ReasonBrowserForAgent = "usage.browser_for_agent" // サービスアカウントがブラウザの UA で使われた
	// 以下は API の重要度（Config.Sensitivity）があるときだけ。
	ReasonSensitiveShift   = "usage.sensitive_shift"   // 重要な API の割合が、いつもより大幅に高い
	ReasonSensitiveBreadth = "usage.sensitive_breadth" // いつもは触らない重要な API を、1 つの枠でいくつも呼んだ
	ReasonSensitiveProbing = "usage.sensitive_probing" // いくつもの重要な API で、拒否（4xx）が続いた
)

var reasons = []string{ReasonNewNetwork, ReasonNewUAClass, ReasonNewPattern, ReasonMixShift, ReasonVolumeSpike, ReasonFailureSpike, ReasonBrowserForAgent,
	ReasonSensitiveShift, ReasonSensitiveBreadth, ReasonSensitiveProbing} // 保存する番号なので、足すときは末尾に

func reasonCode(r string) uint8 { return uint8(slices.Index(reasons, r)) }

// Config は比べ方の設定。ゼロ値の項目は既定の値になる。
type Config struct {
	// HalfLife は組み合わせの回数を半分にする時間。既定 7 日。
	HalfLife time.Duration
	// VolumeHalfLife は曜日・時刻ごとの量の平均を半分忘れる時間。既定 28 日（同じ曜日・時刻は週に 1 回なので、4 回分）。
	VolumeHalfLife time.Duration
	// MinCalls と MinAge に届くまでは使い始めとして、グループ（Org・主体の種類・連携先）のいつもの値と比べ、強さを 1 段下げる。
	// 既定 200 回、7 日。
	MinCalls float64
	MinAge   time.Duration
	// NewShare・NewMinCalls：その枠で、この割合と回数を超えた組み合わせだけを「新しいか」比べる。既定 0.2、20 回。
	NewShare    float64
	NewMinCalls float64
	// RareShare：いつもの割合がこれより小さければ「新しい」とする。既定 0.01。
	RareShare float64
	// SpikeZ・SpikeZAgent：量（log(1+回数)）がいつもより、ばらつきの何倍多ければ知らせるか。サービスアカウントはバッチで揺れるので
	// 別にする。既定 4、6。SpikeMinCalls より少ない枠は見ない（既定 50）。MinStd はばらつきの下限（既定 0.5。約 1.65 倍）。
	SpikeZ, SpikeZAgent, SpikeMinCalls, MinStd float64
	// FailMin・FailRate：失敗がこの回数以上で、割合がこれ以上かつ、いつもの 3 倍以上なら知らせる。既定 20 回、0.5。
	FailMin, FailRate float64
	// MixTVD・MixMinCalls：組み合わせの割合といつもの割合の差（全変動距離）。既定 0.5、50 回。
	MixTVD, MixMinCalls float64
	// Hold は、MEDIUM 以上を知らせた枠をいつもの値に入れずに待つ時間。Confirm で本人が確かめればすぐ入れ、Reject で捨てる。既定 72 時間。
	Hold time.Duration
	// Repeat は、同じ理由をもう一度知らせない時間。既定 24 時間。
	Repeat time.Duration
	// Weight は操作ごとの重み（重い API の 1 回を何回と数えるか）。無ければ 1。費用の重みで、重要度（Sensitivity）とは別。
	Weight func(service, operation string) float64

	// Sensitivity は操作ごとの重要度（Tiers.Lookup や Catalog.Lookup）。false を返した操作は TierInternal として扱い、
	// Undeclared に数える。nil なら重要度による検知をしない。
	Sensitivity func(service, operation string) (Tier, bool)
	// SensMinCalls・SensShift：重要な API の呼び出しが SensMinCalls 回以上で、重要な API の割合（restricted は 2 倍に数える）が
	// いつもより SensShift 以上、かつ 2 倍以上高ければ知らせる。既定 20 回、0.3。
	SensMinCalls, SensShift float64
	// BreadthOps：いつもは触らない（いつもの割合が RareShare 未満の）重要な API を、1 つの枠でこの数以上呼べば知らせる。既定 5。
	BreadthOps float64
	// ProbeMinFails・ProbeOps：重要な API の拒否が ProbeMinFails 回以上、ProbeOps 種類以上で、その割合が半分以上なら知らせる。
	// 既定 10 回、3 種類。
	ProbeMinFails, ProbeOps float64
	// Group は使い始めの主体と比べるグループの名前。既定は Org・主体の種類・主な連携先。監査担当や管理者のように、
	// 重要な API をふだんから多く使う役割はここで分けると、使い始めの誤検知が減る。
	Group func(a audit.Actor, orgID, clientID string) string
}

func (c Config) withDefaults() Config {
	def := func(v *float64, d float64) {
		if *v <= 0 {
			*v = d
		}
	}
	dur := func(v *time.Duration, d time.Duration) {
		if *v <= 0 {
			*v = d
		}
	}
	dur(&c.HalfLife, 7*24*time.Hour)
	dur(&c.VolumeHalfLife, 28*24*time.Hour)
	dur(&c.MinAge, 7*24*time.Hour)
	dur(&c.Hold, 72*time.Hour)
	dur(&c.Repeat, 24*time.Hour)
	def(&c.MinCalls, 200)
	def(&c.NewShare, 0.2)
	def(&c.NewMinCalls, 20)
	def(&c.RareShare, 0.01)
	def(&c.SpikeZ, 4)
	def(&c.SpikeZAgent, 6)
	def(&c.SpikeMinCalls, 50)
	def(&c.MinStd, 0.5)
	def(&c.FailMin, 20)
	def(&c.FailRate, 0.5)
	def(&c.MixTVD, 0.5)
	def(&c.MixMinCalls, 50)
	def(&c.SensMinCalls, 20)
	def(&c.SensShift, 0.3)
	def(&c.BreadthOps, 5)
	def(&c.ProbeMinFails, 10)
	def(&c.ProbeOps, 3)
	return c
}

// Store は「いつもの値」の置き場所。キーは主体かグループ、値は 1 行のバイト列。並行に呼ばれる。
type Store interface {
	// Load は無ければ nil, nil を返す。
	Load(ctx context.Context, key string) ([]byte, error)
	Save(ctx context.Context, key string, value []byte) error
	Delete(ctx context.Context, key string) error
}

// MemoryStore はメモリに置く Store。テストと、1 つのプロセスで試すときに使う。ゼロ値で使える。
type MemoryStore struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (s *MemoryStore) Load(_ context.Context, k string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[k], nil
}

func (s *MemoryStore) Save(_ context.Context, k string, v []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string][]byte{}
	}
	s.m[k] = slices.Clone(v)
	return nil
}

func (s *MemoryStore) Delete(_ context.Context, k string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, k)
	return nil
}

// Len は置いた行の数。Bytes はその大きさの和。
func (s *MemoryStore) Len() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.m) }

func (s *MemoryStore) Bytes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, v := range s.m {
		n += len(v)
	}
	return n
}

// MaxBytes は最も大きい行の大きさ。
func (s *MemoryStore) MaxBytes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, v := range s.m {
		n = max(n, len(v))
	}
	return n
}

// Finding は 1 人の 1 つの枠で見つけた変化。
type Finding struct {
	Actor    audit.Actor
	OrgID    string
	Start    time.Time
	End      time.Time
	Level    Level
	Previous Level
	Reasons  []string
	// New は変化のもとになった組み合わせ・UA の種類・ネットワーク（届いたまとめの名前）。
	New []string
	// Usual はいつもの上位の組み合わせ（名前を残している分）。
	Usual []string
	Calls uint64
	// ColdStart は、使い始めでグループのいつもの値と比べたか。
	ColdStart bool
}

// Detector はまとめを受けて比べる。1 人の行を並行に書き換えないよう、同じ主体のまとめは 1 つの Detector に送る
// （複数のインスタンスなら主体の ID で振り分ける）。
type Detector struct {
	cfg        Config
	store      Store
	key        []byte
	mu         sync.Mutex
	undeclared map[string]uint64
}

// maxUndeclared は、覚えておく宣言の無い操作の数の上限。
const maxUndeclared = 1000

// Undeclared は、重要度の宣言が無かった操作（"サービス 操作"）と、その呼び出しの回数（起動からの合計）を返す。
// 宣言の漏れを見つけるのに使う。CI では Tiers.Missing で、出す前に確かめる。
func (d *Detector) Undeclared() map[string]uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make(map[string]uint64, len(d.undeclared))
	for k, v := range d.undeclared {
		out[k] = v
	}
	return out
}

// tierOf は操作の重要度を引く。d.mu を持って呼ぶ。
func (d *Detector) tierOf(r usage.Rollup) Tier {
	if d.cfg.Sensitivity == nil {
		return TierInternal
	}
	t, ok := d.cfg.Sensitivity(r.Service, r.Operation)
	if ok && int(t) < tiers {
		return t
	}
	k := r.Service + " " + r.Operation
	if _, seen := d.undeclared[k]; seen || len(d.undeclared) < maxUndeclared {
		if d.undeclared == nil {
			d.undeclared = map[string]uint64{}
		}
		d.undeclared[k] += r.Calls()
	}
	return TierInternal
}

// New は Detector を作る。key は組み合わせのハッシュの鍵で、置き場所ごとに秘密にし、変えない（変えるといつもの値と合わなくなる）。
func New(store Store, key []byte, cfg Config) (*Detector, error) {
	if store == nil {
		return nil, errors.New("baseline: a store is required")
	}
	if len(key) < 16 {
		return nil, errors.New("baseline: the hash key must be at least 16 bytes")
	}
	return &Detector{cfg: cfg.withDefaults(), store: store, key: slices.Clone(key)}, nil
}

func actorKey(a audit.Actor) string { return "a:" + a.Type + ":" + a.ID }
func (d *Detector) groupKey(a audit.Actor, org, client string) string {
	if d.cfg.Group != nil {
		return "g:" + d.cfg.Group(a, org, client)
	}
	return "g:" + org + "|" + a.Type + "|" + client
}

func (d *Detector) hash(prefix, s string) [8]byte {
	m := hmac.New(sha256.New, d.key)
	m.Write([]byte(prefix))
	m.Write([]byte(s))
	var out [8]byte
	copy(out[:], m.Sum(nil))
	return out
}

func (d *Detector) itemOf(r usage.Rollup, w float32) item {
	h := d.hash("c|", r.Combo())
	h1 := uint8(binary.LittleEndian.Uint32(h[:4]) % comboBuckets)
	h2 := uint8(binary.LittleEndian.Uint32(h[4:]) % comboBuckets)
	if h2 == h1 {
		h2 = (h1 + 1) % comboBuckets
	}
	u := d.hash("u|", r.UAClass)
	n := d.hash("n|", r.Network.ID)
	o := d.hash("o|", opName(r))
	return item{h1: h1, h2: h2, u: uint8(binary.LittleEndian.Uint32(u[:4]) % uaBuckets),
		n: uint8(binary.LittleEndian.Uint32(n[:4]) % netBuckets), o: uint8(binary.LittleEndian.Uint32(o[:4]) % opBuckets),
		w: w, name: r.Combo()}
}

func opName(r usage.Rollup) string {
	return strconv.Quote(r.Service) + " " + strconv.Quote(r.Operation)
}

// sensOp は 1 つの枠での 1 つの重要な API。
type sensOp struct {
	o            uint8
	tier         Tier
	calls, fails float64
}

// Observe はまとめを主体ごとに比べ、いつもの値を更新して、見つけた変化を返す。
// まとめは時刻の順に届く前提で、ひとつの主体の同じ枠のまとめは 1 回の呼び出しにまとめて渡す（usage.Counter の Flush の単位）。
func (d *Detector) Observe(ctx context.Context, rs []usage.Rollup) ([]Finding, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	groups := map[audit.Actor][]usage.Rollup{}
	var order []audit.Actor
	for _, r := range rs {
		if r.Actor.ID == "" || r.Calls() == 0 {
			continue
		}
		if _, ok := groups[r.Actor]; !ok {
			order = append(order, r.Actor)
		}
		groups[r.Actor] = append(groups[r.Actor], r)
	}
	var out []Finding
	var errs []error
	for _, a := range order {
		f, err := d.observe(ctx, a, groups[a])
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if f != nil {
			out = append(out, *f)
		}
	}
	return out, errors.Join(errs...)
}

func (d *Detector) load(ctx context.Context, key string) (*profile, error) {
	b, err := d.store.Load(ctx, key)
	if err != nil || b == nil {
		return nil, err
	}
	p, err := unmarshal(b)
	if err != nil {
		return nil, nil // 読めない行は捨てて育て直す
	}
	return p, nil
}

func (d *Detector) mature(p *profile, now int64, factor float64) bool {
	return p != nil && p.calls >= d.cfg.MinCalls*factor && float64(now-p.created) >= d.cfg.MinAge.Seconds()
}

// hourly は 1 人の 1 つの枠の量。
type hourly struct {
	start, end   time.Time
	org          string
	pend         pending
	total, calls float64
	fails        float64
	combo        [comboBuckets]float64
	ua           map[uint8]float64
	uaName       map[uint8]string
	uaCalls      map[uint8]float64
	net          map[uint8]float64
	netName      map[uint8]string
	netCalls     map[uint8]float64
	itemCalls    []float64
	client       string
	sens         map[string]*sensOp // 重要な API（サービスと操作の名前 → 量）
}

func (d *Detector) summarize(rs []usage.Rollup) hourly {
	h := hourly{start: rs[0].Start, end: rs[0].End, ua: map[uint8]float64{}, uaName: map[uint8]string{}, uaCalls: map[uint8]float64{},
		net: map[uint8]float64{}, netName: map[uint8]string{}, netCalls: map[uint8]float64{}, sens: map[string]*sensOp{}}
	clients := map[string]float64{}
	byCombo := map[string]int{}
	for _, r := range rs {
		if r.Start.Before(h.start) {
			h.start = r.Start
		}
		if r.End.After(h.end) {
			h.end = r.End
		}
		if h.org == "" {
			h.org = r.OrgID
		}
		calls := float64(r.Calls())
		wt := 1.0
		if d.cfg.Weight != nil {
			if v := d.cfg.Weight(r.Service, r.Operation); v > 0 {
				wt = v
			}
		}
		w := calls * wt
		it := d.itemOf(r, float32(w))
		t := d.tierOf(r)
		h.pend.tier[t] += float32(calls)
		if t.sensitive() {
			name := r.Service + " " + r.Operation
			so := h.sens[name]
			if so == nil {
				so = &sensOp{o: it.o, tier: t}
				h.sens[name] = so
			}
			so.calls += calls
			so.fails += float64(r.Failure)
		}
		if i, ok := byCombo[it.name]; ok {
			h.pend.items[i].w += it.w
			h.itemCalls[i] += calls
		} else {
			byCombo[it.name] = len(h.pend.items)
			h.pend.items = append(h.pend.items, it)
			h.itemCalls = append(h.itemCalls, calls)
		}
		h.combo[it.h1] += w
		h.combo[it.h2] += w
		h.ua[it.u] += w
		h.uaName[it.u] = r.UAClass
		h.uaCalls[it.u] += calls
		h.net[it.n] += w
		h.netName[it.n] = r.Network.ID
		if r.Network.Org != "" {
			h.netName[it.n] = r.Network.ID + " (" + r.Network.Org + ")"
		}
		h.netCalls[it.n] += calls
		h.total += w
		h.calls += calls
		h.fails += float64(r.Failure)
		clients[r.ClientID] += calls
	}
	for c, n := range clients {
		if h.client == "" || n > clients[h.client] || (n == clients[h.client] && c < h.client) {
			h.client = c
		}
	}
	h.pend.at = h.end.Unix()
	h.pend.slot = slotOf(h.start)
	h.pend.vol = float32(math.Log1p(h.total))
	h.pend.reqs = float32(h.calls)
	h.pend.fails = float32(h.fails)
	return h
}

func slotOf(t time.Time) uint8 {
	t = t.UTC()
	return uint8(int(t.Weekday())*24 + t.Hour())
}

func (d *Detector) observe(ctx context.Context, a audit.Actor, rs []usage.Rollup) (*Finding, error) {
	h := d.summarize(rs)
	now := h.end.Unix()
	hl := d.cfg.HalfLife.Seconds()

	p, err := d.load(ctx, actorKey(a))
	if err != nil {
		return nil, err
	}
	if p == nil {
		p = &profile{created: h.start.Unix(), updated: now}
	}
	p.decay(now, hl)
	gk := d.groupKey(a, h.org, h.client)
	g, err := d.load(ctx, gk)
	if err != nil {
		return nil, err
	}
	if g == nil {
		g = &profile{created: h.start.Unix(), updated: now}
	}
	g.decay(now, hl)

	volAlpha := 1 - math.Exp2(-7*24*3600/d.cfg.VolumeHalfLife.Seconds())
	allAlpha := 1 - math.Exp2(-1.0/50)
	// 保留を過ぎた分を入れる
	keep := p.pending[:0]
	for _, e := range p.pending {
		if now-e.at >= int64(d.cfg.Hold.Seconds()) {
			p.merge(e, volAlpha, allAlpha)
		} else {
			keep = append(keep, e)
		}
	}
	p.pending = keep
	ref, cold := p, false
	if !d.mature(p, now, 1) {
		ref, cold = nil, true
		if d.mature(g, now, 20) {
			ref = g
		}
	}
	agent := a.Type == audit.ActorServiceAccount
	found := map[string]bool{}
	var news []string
	if ref != nil && ref.total > 0 {
		rt := float64(ref.total)
		for i, w := range h.net {
			if w/h.total >= d.cfg.NewShare && h.netCalls[i] >= d.cfg.NewMinCalls && float64(ref.net[i])/rt < d.cfg.RareShare {
				found[ReasonNewNetwork] = true
				news = append(news, "network "+h.netName[i])
			}
		}
		for i, w := range h.ua {
			if w/h.total >= d.cfg.NewShare && h.uaCalls[i] >= d.cfg.NewMinCalls && float64(ref.ua[i])/rt < d.cfg.RareShare {
				found[ReasonNewUAClass] = true
				news = append(news, "ua "+h.uaName[i])
				if agent && usage.IsBrowser(h.uaName[i]) {
					found[ReasonBrowserForAgent] = true
				}
			}
		}
		for j, it := range h.pend.items {
			if float64(it.w)/h.total >= d.cfg.NewShare && h.itemCalls[j] >= d.cfg.NewMinCalls &&
				float64(min(ref.combo[it.h1], ref.combo[it.h2]))/rt < d.cfg.RareShare {
				found[ReasonNewPattern] = true
				news = append(news, it.name)
			}
		}
		if h.calls >= d.cfg.MixMinCalls {
			var hs, rs2, tvd float64
			for i := range h.combo {
				hs += h.combo[i]
				rs2 += float64(ref.combo[i])
			}
			for i := range h.combo {
				tvd += math.Abs(h.combo[i]/hs - float64(ref.combo[i])/rs2)
			}
			if tvd/2 >= d.cfg.MixTVD {
				found[ReasonMixShift] = true
			}
		}
	}
	if d.cfg.Sensitivity != nil {
		d.sensitive(&h, p, ref, found, &news)
	}
	if !cold && h.calls >= d.cfg.SpikeMinCalls {
		s := h.pend.slot
		mean, v := float64(p.allMean), float64(p.allVar)
		if p.volN[s] >= 2 {
			mean, v = float64(p.volMean[s]), float64(p.volVar[s])
		}
		z := (float64(h.pend.vol) - mean) / max(math.Sqrt(v), d.cfg.MinStd)
		limit := d.cfg.SpikeZ
		if agent {
			limit = d.cfg.SpikeZAgent
		}
		if p.allN >= 2 && z >= limit {
			found[ReasonVolumeSpike] = true
		}
	}
	if h.fails >= d.cfg.FailMin {
		usual := 0.0
		if p.reqs > 0 {
			usual = float64(p.fails / p.reqs)
		}
		if rate := h.fails / h.calls; rate >= d.cfg.FailRate && rate >= 3*usual {
			found[ReasonFailureSpike] = true
		}
	}

	level := levelOf(found)
	if cold && level > None {
		level--
	}
	var fresh []string
	for _, r := range reasons {
		if found[r] && !recent(p.alerts, r, now, int64(d.cfg.Repeat.Seconds())) {
			fresh = append(fresh, r)
		}
	}

	var f *Finding
	if level > None && len(fresh) > 0 {
		f = &Finding{Actor: a, OrgID: h.org, Start: h.start, End: h.end, Level: level, Previous: p.level, Reasons: fresh,
			New: dedup(news), Usual: p.usual(), Calls: uint64(h.calls), ColdStart: cold}
		for _, r := range fresh {
			p.alerts = setAlert(p.alerts, reasonCode(r), now)
		}
		p.level = level
	}

	held := f != nil && f.Level >= Medium || (level >= Medium && len(fresh) == 0)
	if held {
		e := h.pend
		if len(e.items) > maxItems { // 大きさを抑える：量の多い組み合わせから maxItems まで
			e.items = slices.Clone(e.items)
			slices.SortFunc(e.items, func(a, b item) int {
				if a.w != b.w {
					if a.w > b.w {
						return -1
					}
					return 1
				}
				return strings.Compare(a.name, b.name)
			})
			e.items = e.items[:maxItems]
		}
		p.pending = append(p.pending, e)
		if len(p.pending) > maxPending {
			p.pending = p.pending[len(p.pending)-maxPending:]
		}
	} else {
		p.merge(h.pend, volAlpha, allAlpha)
		g.merge(h.pend, volAlpha, allAlpha)
		g.calls += h.calls
		if err := d.store.Save(ctx, gk, g.marshal()); err != nil {
			return nil, err
		}
	}
	p.calls += h.calls
	if err := d.store.Save(ctx, actorKey(a), p.marshal()); err != nil {
		return nil, err
	}
	return f, nil
}

// sensitive は重要な API の使い方を比べる。
func (d *Detector) sensitive(h *hourly, p, ref *profile, found map[string]bool, news *[]string) {
	if len(h.sens) == 0 {
		return
	}
	var sensCalls, fails float64
	var failOps []string
	for name, so := range h.sens {
		sensCalls += so.calls
		fails += so.fails
		if so.fails > 0 {
			failOps = append(failOps, name)
		}
	}
	// 拒否が続く：いつもの値が無くても見る（権限の無い重要な API を順に試す動き）
	if fails >= d.cfg.ProbeMinFails && float64(len(failOps)) >= d.cfg.ProbeOps && fails/sensCalls >= 0.5 {
		usual := 0.0
		if p.reqs > 0 {
			usual = float64(p.fails / p.reqs)
		}
		if fails/sensCalls >= 3*usual {
			found[ReasonSensitiveProbing] = true
			slices.Sort(failOps)
			for _, n := range failOps {
				*news = append(*news, "denied "+n)
			}
		}
	}
	if ref == nil || ref.total <= 0 {
		return
	}
	// 割合：重要な API の割合（restricted は 2 倍）が、いつもより大幅に高い
	if sensCalls >= d.cfg.SensMinCalls {
		var hs, rs, rt float64
		for t := range tiers {
			hs += Tier(t).weight() * float64(h.pend.tier[t])
			rs += Tier(t).weight() * float64(ref.tier[t])
			rt += float64(ref.tier[t])
		}
		hs /= h.calls
		if rt > 0 {
			rs /= rt
		}
		if hs-rs >= d.cfg.SensShift && hs >= 2*rs {
			found[ReasonSensitiveShift] = true
		}
	}
	// 広さ：いつもは触らない重要な API をいくつも呼んだ
	var rare []string
	for name, so := range h.sens {
		if float64(ref.ops[so.o])/float64(ref.total) < d.cfg.RareShare {
			rare = append(rare, name)
		}
	}
	if float64(len(rare)) >= d.cfg.BreadthOps {
		found[ReasonSensitiveBreadth] = true
		slices.Sort(rare)
		for _, n := range rare {
			*news = append(*news, "sensitive "+n)
		}
	}
}

func levelOf(found map[string]bool) Level {
	l := None
	up := func(v Level) { l = max(l, v) }
	for r := range found {
		switch r {
		case ReasonNewUAClass, ReasonNewPattern, ReasonMixShift:
			up(Low)
		case ReasonNewNetwork, ReasonVolumeSpike, ReasonFailureSpike,
			ReasonSensitiveShift, ReasonSensitiveBreadth, ReasonSensitiveProbing:
			up(Medium)
		case ReasonBrowserForAgent:
			up(High)
		}
	}
	if found[ReasonNewNetwork] && (found[ReasonNewUAClass] || found[ReasonVolumeSpike]) {
		up(High)
	}
	// 重要な API の変化に、別の変化（新しいネットワーク・UA・量・拒否）が重なれば HIGH
	sens := found[ReasonSensitiveShift] || found[ReasonSensitiveBreadth]
	if sens && (found[ReasonNewNetwork] || found[ReasonNewUAClass] || found[ReasonVolumeSpike] ||
		found[ReasonFailureSpike] || found[ReasonSensitiveProbing]) {
		up(High)
	}
	// 重要な API の割合が上がり、しかもいつもは触らないものを広く触った（重要な API を順に探る動き）
	if found[ReasonSensitiveShift] && found[ReasonSensitiveBreadth] {
		up(High)
	}
	return l
}

func recent(as []alert, r string, now, within int64) bool {
	c := reasonCode(r)
	for _, a := range as {
		if a.reason == c && now-a.at < within {
			return true
		}
	}
	return false
}

func setAlert(as []alert, c uint8, now int64) []alert {
	for i := range as {
		if as[i].reason == c {
			as[i].at = now
			return as
		}
	}
	return append(as, alert{reason: c, at: now})
}

func dedup(s []string) []string {
	slices.Sort(s)
	return slices.Compact(s)
}

// Confirm は、本人が「自分だ」と確かめた保留の分をいつもの値に入れ、強さを LOW に戻す。戻したことを iam に伝えるための
// Finding（Level が Low、Previous が前の強さ）を返す。保留が無く強さも LOW 以下なら nil。
func (d *Detector) Confirm(ctx context.Context, a audit.Actor, at time.Time) (*Finding, error) {
	return d.resolve(ctx, a, at, true)
}

// Reject は、本人が「自分ではない」とした保留の分を捨てる（攻撃者の使い方を覚えない）。強さはそのまま。
func (d *Detector) Reject(ctx context.Context, a audit.Actor) error {
	_, err := d.resolve(ctx, a, time.Time{}, false)
	return err
}

func (d *Detector) resolve(ctx context.Context, a audit.Actor, at time.Time, keep bool) (*Finding, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	p, err := d.load(ctx, actorKey(a))
	if err != nil || p == nil {
		return nil, err
	}
	var f *Finding
	if keep {
		volAlpha := 1 - math.Exp2(-7*24*3600/d.cfg.VolumeHalfLife.Seconds())
		allAlpha := 1 - math.Exp2(-1.0/50)
		p.decay(at.Unix(), d.cfg.HalfLife.Seconds())
		for _, e := range p.pending {
			p.merge(e, volAlpha, allAlpha)
		}
		if p.level > Low {
			f = &Finding{Actor: a, Start: at, End: at, Level: Low, Previous: p.level, Usual: p.usual()}
			p.level = Low
		}
	}
	p.pending = nil
	return f, d.store.Save(ctx, actorKey(a), p.marshal())
}

// Forget はその主体のいつもの値を消す（退会。iam の RISC account-purged を受けたときなど）。
func (d *Detector) Forget(ctx context.Context, a audit.Actor) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.store.Delete(ctx, actorKey(a))
}

// Sink は Detector を usage.Sink にする。見つけた変化は OnFinding に渡す。
type Sink struct {
	Detector  *Detector
	OnFinding func(context.Context, Finding) error
}

// WriteRollups は rs を比べ、見つけた変化を OnFinding に渡す。
func (s Sink) WriteRollups(ctx context.Context, rs []usage.Rollup) error {
	fs, err := s.Detector.Observe(ctx, rs)
	errs := []error{err}
	if s.OnFinding != nil {
		for _, f := range fs {
			errs = append(errs, s.OnFinding(ctx, f))
		}
	}
	return errors.Join(errs...)
}
