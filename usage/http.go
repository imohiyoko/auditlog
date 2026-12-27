package usage

import (
	"bufio"
	"net"
	"net/http"
	"net/netip"
)

// HTTPOptions は Middleware の設定。ゼロ値で使える。
type HTTPOptions struct {
	// Operation は操作の名前。無ければ r.Pattern（http.ServeMux が決めたもの）、それも無ければ "unknown"。
	// URL のパスをそのまま使わない（ID が入ると組み合わせが際限なく増える）。
	Operation func(*http.Request) string
	// ClientID はアクセストークンの連携先（例：イントロスペクションの client_id）。無ければ空。
	ClientID func(*http.Request) string
	// RemoteAddr は接続元。無ければ r.RemoteAddr。プロキシの後ろでは、信頼できるプロキシの規則で決めた値を返す
	// （X-Forwarded-For をそのまま信じない）。
	RemoteAddr func(*http.Request) netip.Addr
}

// Middleware は next の呼び出しを数える。主体は ctx（audit.WithSubject）から読むので、認証の後ろに置く。
// 4xx の応答は Failure、5xx は数えない。
func (c *Counter) Middleware(next http.Handler, o HTTPOptions) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		status := sw.status
		if status == 0 {
			status = http.StatusOK
		}
		if status >= 500 {
			return
		}
		call := Call{UserAgent: r.UserAgent(), Failure: status >= 400}
		switch {
		case o.Operation != nil:
			call.Operation = o.Operation(r)
		case r.Pattern != "":
			call.Operation = r.Pattern
		}
		if o.ClientID != nil {
			call.ClientID = o.ClientID(r)
		}
		if o.RemoteAddr != nil {
			call.Addr = o.RemoteAddr(r)
		} else {
			call.Addr = remoteAddr(r.RemoteAddr)
		}
		c.Add(r.Context(), call)
	})
}

func remoteAddr(s string) netip.Addr {
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	a, _ := netip.ParseAddr(s)
	return a
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 && code >= 200 { // 1xx（103 Early Hints など）は最後の応答ではない
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap は http.ResponseController が元の ResponseWriter に届くようにする。
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Flush は、http.Flusher を型で確かめるハンドラー（Server-Sent Events など）でも流せるようにする。
func (w *statusWriter) Flush() { _ = w.FlushError() }

// FlushError は、http.ResponseController の Flush が元の ResponseWriter のエラーを受け取れるようにする。
func (w *statusWriter) FlushError() error {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}

// Hijack は、http.Hijacker を型で確かめるハンドラー（WebSocket など）でも接続を引き取れるようにする。
// 元の ResponseWriter が対応していなければ http.ErrNotSupported を返す。引き取った呼び出しは成功として数える。
func (w *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil && w.status == 0 {
		w.status = http.StatusSwitchingProtocols
	}
	return conn, rw, err
}
