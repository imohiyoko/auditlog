// Package usage は、API の呼び出しを「だれが・どの連携先で・どの操作を・どの種類のアプリで・どのネットワークから・何回」と
// 数え、一定の時間ごと（既定 1 時間）にまとめて出す。
//
// 1 回ごとの呼び出しは外に出さない。出すのはまとめ（Rollup）だけで、IP アドレスはネットワーク（ASN か、鍵付きで
// HMAC にした範囲）に、User-Agent は版を含まない種類（UAClass）にしてから数える。まとめは振る舞いの変化の検知
// （usage/baseline）と、SIEM での調べものに使う。
//
// 数は統計であって監査の記録ではない。プロセスが落ちれば、その時間の分は失う。課金のように正確な数が要るものには使わない。
//
// 使い方：
//
//	c, err := usage.New("sales", usage.NewWriter(os.Stdout), usage.Options{PrefixKey: key})
//	go c.Run(ctx, nil)
//	mux.Handle("/v1/", auth(c.Middleware(api, usage.HTTPOptions{ClientID: clientID})))
package usage

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/imohiyoko/imohiyoko-go/audit"
)

// Type はまとめの種類。監査ログの出来事と分けて送り先と保持期間を決められるように、別の名前にする。
const Type = "usage.rollup"

// SchemaVersion はまとめの形の版。項目を足すだけなら上げない。
const SchemaVersion = 1

// Other は、数える組み合わせの上限を超えたときにまとめる先の値。
const Other = "_other"

// Rollup は、1 人・1 つの時間の枠・1 つの組み合わせの呼び出しの回数。
type Rollup struct {
	Version int         `json:"v"`
	Type    string      `json:"type"`
	Service string      `json:"service"`
	Start   time.Time   `json:"start"`
	End     time.Time   `json:"end"`
	Actor   audit.Actor `json:"actor"`
	OrgID   string      `json:"org_id,omitempty"`
	// ClientID は呼び出しに使われたアクセストークンの連携先（イントロスペクションの client_id）。
	ClientID string `json:"client_id,omitempty"`
	// Operation は操作の名前（既定は http.ServeMux の pattern。例：GET /v1/deals/{id}）。
	Operation string  `json:"operation"`
	UAClass   string  `json:"ua_class"`
	Network   Network `json:"network"`
	Success   uint64  `json:"success"`
	// Failure は 4xx で終わった呼び出し（権限の無い操作を試すなど）。5xx はサービスの側の失敗なので Success にも Failure にも数えない。
	Failure uint64 `json:"failure"`
}

// Calls は呼び出しの回数（成功と失敗の和）。
func (r Rollup) Calls() uint64 { return r.Success + r.Failure }

// Combo は、検知で比べる組み合わせの名前（サービス・操作・連携先・UA の種類・ネットワーク）。
// 項目は strconv.Quote で囲んで並べるので、項目に空白が入っていても別の組み合わせと同じ名前にはならない。
func (r Rollup) Combo() string {
	return strconv.Quote(r.Service) + " " + strconv.Quote(r.Operation) + " " + strconv.Quote(r.ClientID) + " " +
		strconv.Quote(r.UAClass) + " " + strconv.Quote(r.Network.ID)
}

// Sink はまとめの出力先。Counter は送り直さない。エラーは一部またはすべてを受け付けなかったこと（Tee や Writer は途中まで
// 出していることがある）で、そのまとめは失われるか、一部だけが残る。統計なので欠けや重なりは受け入れる。
// ctx の期限を守る Sink にする（Run の最後の Flush には期限を付ける）。
type Sink interface {
	WriteRollups(ctx context.Context, rs []Rollup) error
}

// Call は数える 1 回の呼び出し。
type Call struct {
	// Subject は主体。Actor が空なら ctx の主体（audit.WithSubject）を使う。主体の無い（認証していない）呼び出しは数えない。
	Subject   audit.Subject
	ClientID  string
	Operation string
	UserAgent string
	Addr      netip.Addr
	Failure   bool
}

// Options は Counter の設定。ゼロ値で使える。
type Options struct {
	// Window はまとめる時間の幅。既定 1 時間。枠は Window で切りそろえた時刻から始まる。
	Window time.Duration
	// MaxKeys は 1 つの枠で数える組み合わせの上限。既定 100,000。超えた呼び出しは主体ごとに Other にまとめ、
	// それも置けなければ数えずに Dropped に足す（User-Agent を変え続けられてもメモリが増えない）。
	MaxKeys int
	// MaxKeysPerActor は 1 つの枠で 1 人の主体に数える組み合わせの上限。既定は 2,000（MaxKeys より大きければ MaxKeys）。超えた分は
	// その主体の Other に Org ごとにまとめ、それも上限の 1 割まで増えたら OrgID も Other にする（1 人が User-Agent を変え続けて MaxKeys を埋め、ほかの主体を数えられなくすることを防ぐ）。
	MaxKeysPerActor int
	// Networks は ASN を引く表。無ければ範囲の HMAC になる。
	Networks NetworkResolver
	// PrefixKey は範囲の HMAC の鍵。無ければ起動ごとに作る（再起動で値が変わり、検知の「いつもの値」と合わなくなる）。
	PrefixKey []byte
	// Now は時計（テスト用）。
	Now func() time.Time
}

type key struct {
	actor                              audit.Actor
	org, client, op, ua, netID, netOrg string
	asn                                uint32
}

type count struct{ ok, fail uint64 }

// Counter は呼び出しを数え、枠ごとに Sink に出す。並行に使える。
type Counter struct {
	service string
	sink    Sink
	opt     Options

	mu      sync.Mutex
	start   time.Time
	m       map[key]*count
	actors  map[audit.Actor]int // 今の枠の、主体ごとの組み合わせの数
	closed  []window            // 閉じたがまだ Flush していない枠
	dropped uint64
}

// window は閉じた 1 つの枠。
type window struct {
	start, end time.Time
	m          map[key]*count
}

// rotate は、今の枠が now までに終わっていれば閉じて closed に積み、now の枠を始める。c.mu を持って呼ぶ。
func (c *Counter) rotate(now time.Time) {
	end := c.start.Truncate(c.opt.Window).Add(c.opt.Window)
	if now.Before(end) {
		return
	}
	if len(c.m) > 0 {
		c.closed = append(c.closed, window{start: c.start, end: end, m: c.m})
		c.m, c.actors = map[key]*count{}, map[audit.Actor]int{}
	}
	c.start = now.Truncate(c.opt.Window)
}

const defaultMaxKeysPerActor = 2000

var serviceRE = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)

// New は Counter を作る。service はサービスの名前（audit と同じもの）。
func New(service string, sink Sink, opt Options) (*Counter, error) {
	if !serviceRE.MatchString(service) {
		return nil, fmt.Errorf("usage: service %q: use 1-64 lowercase letters, digits and ._-, starting with a letter", service)
	}
	if sink == nil {
		return nil, errors.New("usage: a sink is required")
	}
	if opt.Window <= 0 {
		opt.Window = time.Hour
	}
	if opt.MaxKeys <= 0 {
		opt.MaxKeys = 100_000
	}
	if opt.MaxKeysPerActor <= 0 {
		opt.MaxKeysPerActor = defaultMaxKeysPerActor
	}
	opt.MaxKeysPerActor = min(opt.MaxKeysPerActor, opt.MaxKeys)
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if len(opt.PrefixKey) == 0 {
		opt.PrefixKey = make([]byte, 32)
		rand.Read(opt.PrefixKey)
	}
	return &Counter{service: service, sink: sink, opt: opt, start: opt.Now().UTC().Truncate(opt.Window), m: map[key]*count{}, actors: map[audit.Actor]int{}}, nil
}

// Add は 1 回の呼び出しを数える。
func (c *Counter) Add(ctx context.Context, call Call) {
	s := call.Subject
	if s.Actor == (audit.Actor{}) {
		s, _ = audit.SubjectFrom(ctx)
	}
	if s.Actor.ID == "" || s.Actor.Type == audit.ActorAnonymous {
		return
	}
	n := NetworkOf(call.Addr, c.opt.Networks, c.opt.PrefixKey)
	k := key{actor: s.Actor, org: s.OrgID, client: clip(call.ClientID), op: clip(call.Operation), ua: UAClass(call.UserAgent), netID: n.ID, netOrg: n.Org, asn: n.ASN}
	if k.op == "" {
		k.op = "unknown"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// 呼び出しの時刻の枠に数える。Flush が遅れても、次の枠の呼び出しを前の枠に入れない。
	c.rotate(c.opt.Now().UTC())
	v := c.m[k]
	if v == nil {
		if len(c.m) >= c.opt.MaxKeys || c.actors[s.Actor] >= c.opt.MaxKeysPerActor {
			k = key{actor: s.Actor, org: s.OrgID, client: Other, op: Other, ua: Other, netID: Other}
			if c.m[k] == nil && c.actors[s.Actor] >= c.opt.MaxKeysPerActor+c.opt.MaxKeysPerActor/10 {
				// Org を変え続けると Org ごとのまとめも増え続けるので、Org もまとめる
				k.org = Other
			}
			if v = c.m[k]; v == nil && len(c.m) >= c.opt.MaxKeys+c.opt.MaxKeys/10 {
				c.dropped++
				return
			}
		}
		if v == nil {
			v = &count{}
			c.m[k] = v
			c.actors[s.Actor]++
		}
	}
	if call.Failure {
		v.fail++
	} else {
		v.ok++
	}
}

func clip(s string) string {
	if len(s) > 200 {
		return s[:200]
	}
	return s
}

// Dropped は、上限を超えて数えられなかった呼び出しの回数（起動からの合計）。
func (c *Counter) Dropped() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dropped
}

// Flush は、閉じた枠と今の枠を Sink に出す。今の枠がまだ途中なら、今の時刻で区切って出す（次の枠は今の時刻から始まる）。
func (c *Counter) Flush(ctx context.Context) error {
	c.mu.Lock()
	now := c.opt.Now().UTC()
	c.rotate(now)
	if len(c.m) > 0 {
		c.closed = append(c.closed, window{start: c.start, end: now, m: c.m})
		c.m, c.actors = map[key]*count{}, map[audit.Actor]int{}
		c.start = now
	}
	ws := c.closed
	c.closed = nil
	c.mu.Unlock()
	if len(ws) == 0 {
		return nil
	}
	var rs []Rollup
	for _, w := range ws {
		for k, v := range w.m {
			rs = append(rs, Rollup{Version: SchemaVersion, Type: Type, Service: c.service, Start: w.start, End: w.end,
				Actor: k.actor, OrgID: k.org, ClientID: k.client, Operation: k.op, UAClass: k.ua,
				Network: Network{ID: k.netID, ASN: k.asn, Org: k.netOrg}, Success: v.ok, Failure: v.fail})
		}
	}
	SortRollups(rs)
	return c.sink.WriteRollups(ctx, rs)
}

// SortRollups は、主体・組み合わせの順に並べる（同じ入力なら同じ出力にする）。
func SortRollups(rs []Rollup) {
	slices.SortFunc(rs, func(a, b Rollup) int {
		return cmp.Or(a.Start.Compare(b.Start), cmp.Compare(a.Actor.Type, b.Actor.Type), cmp.Compare(a.Actor.ID, b.Actor.ID),
			cmp.Compare(a.OrgID, b.OrgID), cmp.Compare(a.Combo(), b.Combo()))
	})
}

// finalFlushTimeout は、Run が止まるときの最後の Flush の期限。出力先が応答しなくてもサービスの停止を止めない。
const finalFlushTimeout = 10 * time.Second

// Run は枠の終わりごとに Flush する。ctx が終われば最後に 1 度 Flush して戻る。Flush のエラーは onError に渡す（nil なら捨てる）。
func (c *Counter) Run(ctx context.Context, onError func(error)) {
	report := func(err error) {
		if err != nil && onError != nil {
			onError(err)
		}
	}
	for {
		now := c.opt.Now()
		next := now.Truncate(c.opt.Window).Add(c.opt.Window)
		t := time.NewTimer(next.Sub(now))
		select {
		case <-ctx.Done():
			t.Stop()
			fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finalFlushTimeout)
			report(c.Flush(fctx))
			cancel()
			return
		case <-t.C:
			report(c.Flush(ctx))
		}
	}
}
