package ssf

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// 受け手の側（mdm の ADR 0021）。IAM が本人の答え（「自分だ」「自分ではない」）を CAEP の risk-level-change にして push（RFC 8935）で
// 送ってくるのを受ける。確かめるのは署名（ES256、IAM の JWKS）・iss・aud・iat・jti の重複・push の Bearer。

// RiskSignal は受けた risk-level-change。主体は IAM の iss_sub。
type RiskSignal struct {
	Subject string // IAM の sub
	Level   string // current_level（LOW・MEDIUM・HIGH）
	Reason  string // risk_reason（IAM の本人の答えなら user_confirmed・user_denied）
	// Initiator は initiating_entity（本人の答えなら user）。
	Initiator string
	At        time.Time // event_timestamp（無ければ iat）
}

// Inbound は IAM からの SET を受ける。
type Inbound struct {
	// Issuer は送り手（IAM）の iss。sub_id の iss もこれに限る。
	Issuer string
	// Audience は受ける aud（IAM のストリームの持ち主のサービスアカウントの ID）。
	Audience string
	// PushToken は送り手が Authorization: Bearer に付ける値。
	PushToken string
	// JWKSURI は送り手の公開鍵（IAM の jwks_uri）。
	JWKSURI string
	// SeenDir は扱った jti を覚えるディレクトリー（再起動しても同じ SET を 2 度扱わない）。空ならプロセスの中だけ。
	SeenDir string
	// OnRisk は受けた risk-level-change を渡す先。エラーなら送り手に送り直してもらう（503）。
	OnRisk func(context.Context, RiskSignal) error
	HTTP   *http.Client
	Clock  func() time.Time
	Logger *slog.Logger

	mu       sync.Mutex
	keys     map[string]*ecdsa.PublicKey
	fetched  time.Time
	seen     map[string]time.Time
	inflight map[string]bool
	purged   time.Time
}

const (
	maxSETBytes   = 64 << 10
	maxSETAge     = 24 * time.Hour // iat がこれより古い SET は受けない（jti を覚える期間）
	setSkew       = 5 * time.Minute
	jwksTTL       = time.Hour
	jwksMinFetch  = time.Minute
	maxJWKSBytes  = 256 << 10
	receiveTimout = 10 * time.Second
)

func (r *Inbound) now() time.Time {
	if r.Clock != nil {
		return r.Clock()
	}
	return time.Now()
}

func (r *Inbound) logger() *slog.Logger {
	if r.Logger != nil {
		return r.Logger
	}
	return slog.Default()
}

// ServeHTTP は push の受け口（POST）。
func (r *Inbound) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	got, ok := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
	if !ok || r.PushToken == "" || subtle.ConstantTimeCompare([]byte(got), []byte(r.PushToken)) != 1 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="ssf"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, maxSETBytes+1))
	if err != nil || len(body) > maxSETBytes {
		setError(w, "invalid_request", "body too large or unreadable")
		return
	}
	sig, jti, err := r.verify(req.Context(), bytes.TrimSpace(body))
	if err != nil {
		var se *setErr
		if errors.As(err, &se) {
			setError(w, se.code, se.desc)
			return
		}
		r.logger().Warn("ssf: SET を確かめられない", "err", err)
		http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
		return
	}
	switch r.claim(jti) {
	case claimSeen:
		w.WriteHeader(http.StatusAccepted) // 同じ SET はもう受けた
		return
	case claimBusy:
		// 同じ SET をまだ扱っている。扱えなかったときに送り直してもらえるよう、受けたとは返さない。
		http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
		return
	case claimFailed:
		http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
		return
	}
	if sig != nil && r.OnRisk != nil {
		if err := r.OnRisk(req.Context(), *sig); err != nil {
			r.release(jti, false)
			r.logger().Warn("ssf: 受けた risk-level-change を扱えない", "err", err)
			http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
			return
		}
	}
	if err := r.release(jti, true); err != nil {
		r.logger().Warn("ssf: 受けた jti を覚えられない", "err", err)
	}
	w.WriteHeader(http.StatusAccepted)
}

// setErr は RFC 8935 の 400 の応答（err・description）。
type setErr struct{ code, desc string }

func (e *setErr) Error() string { return e.code + ": " + e.desc }

func setError(w http.ResponseWriter, code, desc string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{"err": code, "description": desc})
}

// verify は SET を確かめ、risk-level-change なら中身を返す（ほかのイベントは nil）。
func (r *Inbound) verify(ctx context.Context, compact []byte) (*RiskSignal, string, error) {
	parts := strings.Split(string(compact), ".")
	if len(parts) != 3 {
		return nil, "", &setErr{"invalid_request", "malformed SET"}
	}
	var h struct{ Alg, Kid, Typ string }
	if err := decodeSegment(parts[0], &h); err != nil || h.Alg != "ES256" || h.Typ != "secevent+jwt" {
		return nil, "", &setErr{"invalid_request", "unexpected header"}
	}
	rawSig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(rawSig) != 64 {
		return nil, "", &setErr{"invalid_request", "malformed signature"}
	}
	key, err := r.key(ctx, h.Kid)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(key, sum[:], new(big.Int).SetBytes(rawSig[:32]), new(big.Int).SetBytes(rawSig[32:])) {
		return nil, "", &setErr{"invalid_key", "signature verification failed"}
	}
	var c struct {
		Iss    string          `json:"iss"`
		Aud    json.RawMessage `json:"aud"`
		Iat    int64           `json:"iat"`
		JTI    string          `json:"jti"`
		Exp    *int64          `json:"exp"`
		SubID  map[string]any  `json:"sub_id"`
		Events map[string]map[string]any
	}
	if err := decodeSegment(parts[1], &c); err != nil || c.JTI == "" || len(c.Events) != 1 {
		return nil, "", &setErr{"invalid_request", "invalid SET claims"}
	}
	if c.Iss != r.Issuer {
		return nil, "", &setErr{"invalid_issuer", "unexpected issuer"}
	}
	if !hasAudience(c.Aud, r.Audience) {
		return nil, "", &setErr{"invalid_audience", "unexpected audience"}
	}
	now := r.now()
	iat := time.Unix(c.Iat, 0)
	if c.Iat == 0 || iat.After(now.Add(setSkew)) || iat.Before(now.Add(-maxSETAge)) || c.Exp != nil {
		return nil, "", &setErr{"invalid_request", "iat out of range"}
	}
	ev, ok := c.Events[EventRiskLevelChange]
	if !ok {
		return nil, c.JTI, nil
	}
	str := func(m map[string]any, k string) string { v, _ := m[k].(string); return v }
	if str(c.SubID, "format") != "iss_sub" || str(c.SubID, "iss") != r.Issuer || str(c.SubID, "sub") == "" {
		return nil, c.JTI, nil // ほかの IdP の人は、このサービスの人に結び付けない
	}
	s := &RiskSignal{Subject: str(c.SubID, "sub"), Level: str(ev, "current_level"), Reason: str(ev, "risk_reason"),
		Initiator: str(ev, "initiating_entity"), At: iat}
	if ts, ok := ev["event_timestamp"].(float64); ok && ts > 0 {
		s.At = time.Unix(int64(ts), 0)
	}
	return s, c.JTI, nil
}

func decodeSegment(seg string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func hasAudience(raw json.RawMessage, want string) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == want
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		for _, a := range many {
			if a == want {
				return true
			}
		}
	}
	return false
}

type claimResult int

const (
	claimNew claimResult = iota
	claimSeen
	claimBusy
	claimFailed
)

// claim は jti を扱い始める。もう扱った（覚えている）なら claimSeen、ほかの要求が扱っている最中なら claimBusy。
// 扱った jti は SeenDir があればファイルに、無ければプロセスの中に、maxSETAge の間覚える（それより古い iat の SET は受けない）。
// ファイルに覚えるのは、再起動の後に送り直された古い答えを、新しい保留に当てないため。
func (r *Inbound) claim(jti string) claimResult {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.inflight[jti] {
		return claimBusy
	}
	seen, err := r.seenLocked(jti)
	if err != nil {
		r.logger().Warn("ssf: 受けた jti を読めない", "err", err)
		return claimFailed
	}
	if seen {
		return claimSeen
	}
	if r.inflight == nil {
		r.inflight = map[string]bool{}
	}
	r.inflight[jti] = true
	return claimNew
}

// release は扱い終えた jti を、done なら覚える（扱えなければ忘れ、送り直しで扱う）。
func (r *Inbound) release(jti string, done bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.inflight, jti)
	if !done {
		return nil
	}
	now := r.now()
	r.purgeLocked(now)
	if r.SeenDir == "" {
		if r.seen == nil {
			r.seen = map[string]time.Time{}
		}
		r.seen[jti] = now
		return nil
	}
	if err := os.MkdirAll(r.SeenDir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(r.seenPath(jti), nil, 0o600)
}

func (r *Inbound) seenPath(jti string) string {
	sum := sha256.Sum256([]byte(jti))
	return filepath.Join(r.SeenDir, hex.EncodeToString(sum[:]))
}

func (r *Inbound) seenLocked(jti string) (bool, error) {
	if r.SeenDir == "" {
		_, ok := r.seen[jti]
		return ok, nil
	}
	_, err := os.Stat(r.seenPath(jti))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// purgeLocked は maxSETAge より前に覚えた jti を忘れる（ファイルは 1 時間に 1 度だけ見る）。
func (r *Inbound) purgeLocked(now time.Time) {
	keep := maxSETAge + setSkew
	for k, t := range r.seen {
		if now.Sub(t) > keep {
			delete(r.seen, k)
		}
	}
	if r.SeenDir == "" || now.Sub(r.purged) < time.Hour {
		return
	}
	r.purged = now
	ents, err := os.ReadDir(r.SeenDir)
	if err != nil {
		return
	}
	for _, e := range ents {
		if info, err := e.Info(); err == nil && now.Sub(info.ModTime()) > keep {
			_ = os.Remove(filepath.Join(r.SeenDir, e.Name()))
		}
	}
}

// key は kid の公開鍵。覚えている鍵が古いか、知らない kid なら（1 分に 1 度まで）取り直す。
func (r *Inbound) key(ctx context.Context, kid string) (*ecdsa.PublicKey, error) {
	r.mu.Lock()
	k, ok := r.keys[kid]
	stale := time.Since(r.fetched) > jwksTTL
	recent := time.Since(r.fetched) < jwksMinFetch
	r.mu.Unlock()
	if ok && !stale {
		return k, nil
	}
	if !ok && recent {
		// 取り直したばかり。鍵を入れ替えた直後かもしれないので、少し後に送り直してもらう（503）。
		return nil, errors.New("unknown key; jwks was fetched recently")
	}
	keys, err := r.fetch(ctx)
	if err != nil {
		if ok {
			return k, nil // 取り直せなければ覚えている鍵で確かめる
		}
		return nil, fmt.Errorf("ssf: jwks: %w", err)
	}
	r.mu.Lock()
	r.keys, r.fetched = keys, time.Now()
	r.mu.Unlock()
	if k, ok := keys[kid]; ok {
		return k, nil
	}
	return nil, &setErr{"invalid_key", "unknown key"}
}

func (r *Inbound) fetch(ctx context.Context) (map[string]*ecdsa.PublicKey, error) {
	ctx, cancel := context.WithTimeout(ctx, receiveTimout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.JWKSURI, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	client := r.HTTP
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	var set struct {
		Keys []struct{ Kty, Crv, Kid, Use, X, Y string }
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJWKSBytes)).Decode(&set); err != nil {
		return nil, err
	}
	out := map[string]*ecdsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "EC" || k.Crv != "P-256" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		x, err1 := base64.RawURLEncoding.DecodeString(k.X)
		y, err2 := base64.RawURLEncoding.DecodeString(k.Y)
		if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
			continue
		}
		raw := append(append([]byte{4}, x...), y...)
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
		if err != nil {
			continue
		}
		out[k.Kid] = pub
	}
	return out, nil
}
