// Package netguard は、利用者が渡した URL（Webhook の送り先、IdP のメタデータなど）へサーバーからつなぐときに、
// サーバーの内側（ループバック・社内のアドレス・クラウドのメタデータなど）へ届かないようにする（SSRF の対策）。
//
// 名前を引いたあとの、実際につなぐアドレスで確かめる。つなぐたびに確かめるので、名前の答えを途中で変える
// DNS rebinding も防ぐ。転送（リダイレクト）は追わず、プロキシは使わない（プロキシの先を確かめられないため）。
//
//	c := netguard.Client(netguard.Options{})
//	resp, err := c.Do(req) // 公開のアドレスでなければ errors.Is(err, netguard.ErrNotPublic)
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

// ErrNotPublic は、つなぐ先がインターネットの公開のアドレスではないこと。
var ErrNotPublic = errors.New("netguard: not a public address")

// 公開のアドレスとみなさない範囲のうち、net/netip の判定（IsPrivate など）で分からないもの。
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // この網
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF のプロトコルの割り当て
	netip.MustParsePrefix("192.0.2.0/24"),    // 文書用
	netip.MustParsePrefix("198.18.0.0/15"),   // 試験
	netip.MustParsePrefix("198.51.100.0/24"), // 文書用
	netip.MustParsePrefix("203.0.113.0/24"),  // 文書用
	netip.MustParsePrefix("240.0.0.0/4"),     // 予約・ブロードキャスト
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64（内部の IPv4 に変換されうる）
	netip.MustParsePrefix("64:ff9b:1::/48"),  // ローカルの変換
	netip.MustParsePrefix("100::/64"),        // 捨てる用
	netip.MustParsePrefix("2001:db8::/32"),   // 文書用
	netip.MustParsePrefix("2002::/16"),       // 6to4（IPv4 を埋め込む）
	netip.MustParsePrefix("fec0::/10"),       // 古いサイトローカル
}

// PublicAddr は、a がインターネットの公開のユニキャストアドレスかを返す。
// IPv4 を埋め込んだ IPv6 の範囲（NAT64・6to4）は、中の IPv4 によらず公開とみなさない。
func PublicAddr(a netip.Addr) bool {
	// Unmap はゾーンを落とすので、その前に確かめる（::ffff:8.8.8.8%eth0 を通さない）
	if a.Zone() != "" {
		return false
	}
	a = a.Unmap()
	if !a.IsValid() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// Control は net.Dialer の Control に渡す関数。実際につなぐアドレスが公開のものでなければ ErrNotPublic を返す。
// 自分で Dialer や Transport を組むときに使う。
func Control(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrNotPublic, address)
	}
	if !PublicAddr(ap.Addr()) {
		return fmt.Errorf("%w: %s", ErrNotPublic, ap.Addr())
	}
	return nil
}

// Options は Client と Transport の設定。0 の項目は既定の値。
type Options struct {
	// Timeout は Client の要求 1 回の全体の期限。既定 30 秒。Transport には効かない（使う側の Client の期限に任せる）。
	Timeout time.Duration
	// DialTimeout はつなぐまでの期限。既定 10 秒。
	DialTimeout time.Duration
}

func (o Options) timeout() time.Duration {
	if o.Timeout > 0 {
		return o.Timeout
	}
	return 30 * time.Second
}

func (o Options) dialTimeout() time.Duration {
	if o.DialTimeout > 0 {
		return o.DialTimeout
	}
	return 10 * time.Second
}

// Transport は、公開のアドレスにだけつなぐ http.Transport を返す。プロキシは使わない。
func Transport(o Options) *http.Transport {
	d := &net.Dialer{Timeout: o.dialTimeout(), Control: Control}
	return &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return d.DialContext(ctx, network, addr)
		},
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConns:        10,
		IdleConnTimeout:     time.Minute,
	}
}

// Client は、公開のアドレスにだけつなぎ、転送を追わない http.Client を返す。
// 転送の応答（3xx）はそのまま返る。追いたいときは、Location を確かめてから同じ Client でもう一度送る。
func Client(o Options) *http.Client {
	return &http.Client{
		Timeout:       o.timeout(),
		Transport:     Transport(o),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
