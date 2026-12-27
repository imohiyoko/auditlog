package ssf

import (
	"context"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

// Receiver は SET を push で送る受け手（IAM の受け口など）。
type Receiver struct {
	// URL は push の受け口（IAM なら https://iam.example/ssf/receiver/{送信側の ID}）。
	URL string
	// PushToken は受け手が出した Bearer の値。
	PushToken string
	// Audience は SET の aud。
	Audience string
}

// Notifier は risk-level-change を 1 つの受け手に送る送信側。待ちはプロセスの中に持ち、送れなければ Backoff で送り直す。
// 再起動で待ちは消える（使い方の変化の知らせは、次の変化でまた送る）。送り直しを DB に持つ送信側（mdm の Transmitter）が要らない
// サービス向け。
type Notifier struct {
	Signer   *Signer
	Issuer   string // 送信側の iss（このサービスの公開の URL）。JWKS は <Issuer>/.well-known/jwks.json に置く
	Receiver Receiver
	// HTTP は受け手に送るクライアント。nil なら Send の既定。
	HTTP *http.Client
	// Max は待ちに置く数の上限（既定 1000）。超えたら古いものから捨てる。
	Max    int
	Clock  func() time.Time
	Logger *slog.Logger

	mu    sync.Mutex
	queue []pending
}

type pending struct {
	set      string
	next     time.Time
	attempts int
}

func (n *Notifier) now() time.Time {
	if n.Clock != nil {
		return n.Clock()
	}
	return time.Now()
}

func (n *Notifier) log() *slog.Logger {
	if n.Logger != nil {
		return n.Logger
	}
	return slog.Default()
}

// Enqueue は risk-level-change を署名して、送る待ちに入れる。主体の無い知らせは送らない。
func (n *Notifier) Enqueue(_ context.Context, c RiskChange) error {
	if n == nil || c.Issuer == "" || c.Subject == "" {
		return nil
	}
	now := n.now()
	set, err := n.Signer.Sign(RiskSET(n.Issuer, n.Receiver.Audience, c, now))
	if err != nil {
		return err
	}
	max := n.Max
	if max <= 0 {
		max = 1000
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.queue) >= max {
		n.log().Warn("ssf: 送る待ちが上限に達したので、古い知らせを捨てる", "max", max)
		n.queue = n.queue[len(n.queue)-max+1:]
	}
	n.queue = append(n.queue, pending{set: set, next: now})
	return nil
}

// Pending は送る待ちの数。
func (n *Notifier) Pending() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.queue)
}

// DeliverDue は送る時刻が来た SET を送る。
func (n *Notifier) DeliverDue(ctx context.Context) {
	now := n.now()
	n.mu.Lock()
	var due []pending
	rest := n.queue[:0:0]
	for _, p := range n.queue {
		if p.next.After(now) {
			rest = append(rest, p)
		} else {
			due = append(due, p)
		}
	}
	n.queue = rest
	n.mu.Unlock()

	var retry []pending
	for _, p := range due {
		done, msg := Send(ctx, n.HTTP, n.Receiver.URL, n.Receiver.PushToken, p.set)
		if done {
			if msg != "" {
				n.log().Warn("ssf: 受け手が SET を受けなかった", "err", msg)
			}
			continue
		}
		n.log().Warn("ssf: 送れなかった。あとで送り直す", "err", msg)
		p.next = n.now().Add(Backoff(p.attempts))
		p.attempts++
		retry = append(retry, p)
	}
	if len(retry) > 0 {
		n.mu.Lock()
		n.queue = append(retry, n.queue...)
		n.mu.Unlock()
	}
}

// Run は interval ごとに送る。ctx が終われば戻る。
func (n *Notifier) Run(ctx context.Context, interval time.Duration) {
	tk := time.NewTicker(interval)
	defer tk.Stop()
	for {
		n.DeliverDue(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
		}
	}
}

// Handler は /.well-known/jwks.json と /.well-known/ssf-configuration（受け手が SET を確かめるのに使う）。
func (n *Notifier) Handler() http.Handler {
	return WellKnown(n.Signer, n.Issuer)
}

// WellKnown は送信側の /.well-known/jwks.json と /.well-known/ssf-configuration。
func WellKnown(s *Signer, issuer string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/jwk-set+json")
		w.Header().Set("Cache-Control", "max-age=300")
		_, _ = w.Write(s.JWKS())
	})
	mux.HandleFunc("GET /.well-known/ssf-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(Configuration(issuer))
	})
	return mux
}
