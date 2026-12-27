package baseline

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"slices"
)

// 入れ物の数。変えると保存した「いつもの値」と合わなくなるので、変えるときは profileVersion を上げる。
const (
	comboBuckets   = 128 // 組み合わせ（サービス・操作・連携先・UA の種類・ネットワーク）。1 つの組み合わせが 2 つに入る
	uaBuckets      = 32  // UA の種類だけ
	netBuckets     = 32  // ネットワークだけ
	opBuckets      = 64  // サービスと操作だけ（重要な API をいくつ新しく触ったかを見る）
	slots          = 168 // 曜日と時刻（UTC）
	topK           = 8   // 名前も残す上位の組み合わせ
	maxPending     = 8   // 保留にする時間の枠の数
	maxItems       = 64  // 保留の 1 つの枠に残す組み合わせの数
	profileVersion = 1
)

// profile は 1 人（またはグループ）の「いつもの値」。生のログは持たない。
type profile struct {
	updated, created int64   // UNIX 秒。updated は最後に減らした時刻
	calls            float64 // 起動からの呼び出しの数（減らさない。使い始めの判定に使う）
	total            float32 // combo の和（減らす）。1 つの組み合わせは 2 つの入れ物に入るが、total には 1 回だけ足す
	combo            [comboBuckets]float32
	ua               [uaBuckets]float32
	net              [netBuckets]float32
	ops              [opBuckets]float32
	tier             [tiers]float32 // 重要度ごとの呼び出しの回数（減らす）
	reqs, fails      float32        // 失敗の割合のための回数（減らす）
	volMean, volVar  [slots]float32
	volN             [slots]uint8
	allMean, allVar  float32
	allN             uint16
	top              []topEntry
	alerts           []alert
	level            Level
	pending          []pending
}

type topEntry struct {
	name  string
	count float32
	err   float32 // Space-Saving の過大評価の上限
}

type alert struct {
	reason uint8
	at     int64
}

// pending は、知らせた枠の、まだ「いつもの値」に入れていない分。
type pending struct {
	at          int64
	slot        uint8
	vol         float32
	reqs, fails float32
	tier        [tiers]float32
	items       []item
}

// item は 1 つの組み合わせの 1 つの枠での量。
type item struct {
	h1, h2, u, n, o uint8
	w               float32
	name            string
}

func (p *profile) decay(now int64, halfLife float64) {
	if now <= p.updated {
		return
	}
	f := float32(math.Exp2(-float64(now-p.updated) / halfLife))
	p.updated = now
	if f == 1 {
		return
	}
	p.total *= f
	p.reqs *= f
	p.fails *= f
	for i := range p.combo {
		p.combo[i] *= f
	}
	for i := range p.ua {
		p.ua[i] *= f
	}
	for i := range p.net {
		p.net[i] *= f
	}
	for i := range p.ops {
		p.ops[i] *= f
	}
	for i := range p.tier {
		p.tier[i] *= f
	}
	for i := range p.top {
		p.top[i].count *= f
		p.top[i].err *= f
	}
}

// merge は 1 つの枠の量を「いつもの値」に足す。
func (p *profile) merge(e pending, volAlpha, allAlpha float64) {
	for _, it := range e.items {
		p.combo[it.h1] += it.w
		p.combo[it.h2] += it.w
		p.ua[it.u] += it.w
		p.net[it.n] += it.w
		p.ops[it.o] += it.w
		p.total += it.w
		p.addTop(it.name, it.w)
	}
	p.reqs += e.reqs
	p.fails += e.fails
	for i := range p.tier {
		p.tier[i] += e.tier[i]
	}
	s := e.slot
	p.volMean[s], p.volVar[s] = ewma(p.volMean[s], p.volVar[s], p.volN[s] == 0, e.vol, volAlpha)
	if p.volN[s] < math.MaxUint8 {
		p.volN[s]++
	}
	p.allMean, p.allVar = ewma(p.allMean, p.allVar, p.allN == 0, e.vol, allAlpha)
	if p.allN < math.MaxUint16 {
		p.allN++
	}
}

// ewma は指数移動平均の平均とばらつきを更新する。
func ewma(mean, v float32, first bool, x float32, alpha float64) (float32, float32) {
	if first {
		return x, 0
	}
	a := float32(alpha)
	d := x - mean
	inc := a * d
	return mean + inc, (1 - a) * (v + d*inc)
}

// addTop は Space-Saving で上位の組み合わせを追う。
func (p *profile) addTop(name string, w float32) {
	for i := range p.top {
		if p.top[i].name == name {
			p.top[i].count += w
			return
		}
	}
	if len(p.top) < topK {
		p.top = append(p.top, topEntry{name: name, count: w})
		return
	}
	m := 0
	for i := range p.top {
		if p.top[i].count < p.top[m].count {
			m = i
		}
	}
	p.top[m] = topEntry{name: name, count: p.top[m].count + w, err: p.top[m].count}
}

func (p *profile) usual() []string {
	t := slices.Clone(p.top)
	slices.SortFunc(t, func(a, b topEntry) int {
		switch {
		case a.count > b.count:
			return -1
		case a.count < b.count:
			return 1
		}
		return 0
	})
	var out []string
	for _, e := range t {
		if e.count-e.err > 0 {
			out = append(out, e.name)
		}
	}
	return out
}

// 保存の形。小さく、言語によらず読めるように固定の長さの数を並べる（リトルエンディアン）。

func (p *profile) marshal() []byte {
	var b bytes.Buffer
	w := func(v any) { binary.Write(&b, binary.LittleEndian, v) }
	str := func(s string) {
		if len(s) > math.MaxUint16 {
			s = s[:math.MaxUint16]
		}
		w(uint16(len(s)))
		b.WriteString(s)
	}
	w(uint8(profileVersion))
	w(p.updated)
	w(p.created)
	w(p.calls)
	w(p.total)
	w(p.combo)
	w(p.ua)
	w(p.net)
	w(p.ops)
	w(p.tier)
	w(p.reqs)
	w(p.fails)
	w(p.volMean)
	w(p.volVar)
	w(p.volN)
	w(p.allMean)
	w(p.allVar)
	w(p.allN)
	w(uint8(p.level))
	w(uint8(len(p.top)))
	for _, e := range p.top {
		str(e.name)
		w(e.count)
		w(e.err)
	}
	w(uint8(len(p.alerts)))
	for _, a := range p.alerts {
		w(a.reason)
		w(a.at)
	}
	w(uint8(len(p.pending)))
	for _, e := range p.pending {
		w(e.at)
		w(e.slot)
		w(e.vol)
		w(e.reqs)
		w(e.fails)
		w(e.tier)
		w(uint8(len(e.items)))
		for _, it := range e.items {
			w([5]uint8{it.h1, it.h2, it.u, it.n, it.o})
			w(it.w)
			str(it.name)
		}
	}
	return b.Bytes()
}

var errProfile = errors.New("baseline: unreadable profile")

func unmarshal(data []byte) (*profile, error) {
	r := bytes.NewReader(data)
	var err error
	rd := func(v any) {
		if err == nil {
			err = binary.Read(r, binary.LittleEndian, v)
		}
	}
	str := func() string {
		var n uint16
		rd(&n)
		if err != nil {
			return ""
		}
		s := make([]byte, n)
		if _, e := io.ReadFull(r, s); e != nil {
			err = e
		}
		return string(s)
	}
	var v, lvl, n uint8
	rd(&v)
	if err != nil || v != profileVersion {
		return nil, errProfile
	}
	p := &profile{}
	rd(&p.updated)
	rd(&p.created)
	rd(&p.calls)
	rd(&p.total)
	rd(&p.combo)
	rd(&p.ua)
	rd(&p.net)
	rd(&p.ops)
	rd(&p.tier)
	rd(&p.reqs)
	rd(&p.fails)
	rd(&p.volMean)
	rd(&p.volVar)
	rd(&p.volN)
	rd(&p.allMean)
	rd(&p.allVar)
	rd(&p.allN)
	rd(&lvl)
	p.level = Level(lvl)
	rd(&n)
	for range n {
		e := topEntry{name: str()}
		rd(&e.count)
		rd(&e.err)
		p.top = append(p.top, e)
	}
	rd(&n)
	for range n {
		var a alert
		rd(&a.reason)
		rd(&a.at)
		p.alerts = append(p.alerts, a)
	}
	rd(&n)
	for range n {
		var e pending
		var m uint8
		rd(&e.at)
		rd(&e.slot)
		rd(&e.vol)
		rd(&e.reqs)
		rd(&e.fails)
		rd(&e.tier)
		rd(&m)
		for range m {
			var h [5]uint8
			rd(&h)
			it := item{h1: h[0] % comboBuckets, h2: h[1] % comboBuckets, u: h[2] % uaBuckets, n: h[3] % netBuckets, o: h[4] % opBuckets}
			rd(&it.w)
			it.name = str()
			e.items = append(e.items, it)
		}
		e.slot %= slots
		p.pending = append(p.pending, e)
	}
	if err != nil || r.Len() != 0 {
		return nil, errProfile
	}
	return p, nil
}
