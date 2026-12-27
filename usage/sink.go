package usage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
)

// Writer はまとめを 1 行ずつの JSON（JSON Lines）で書く Sink。標準出力に出し、ログの収集の仕組みで SIEM に送る使い方を想定する。
// 書き込みは ctx の期限を見ない。止まることのある出力先（ネットワークなど）には、期限の付いた io.Writer を渡す。
type Writer struct {
	mu   sync.Mutex
	w    io.Writer
	ocsf bool
}

// NewWriter は w にこのパッケージの形（Rollup の JSON）で書く Sink を作る。
func NewWriter(w io.Writer) *Writer { return &Writer{w: w} }

// NewOCSFWriter は w に OCSF 1.3 の API Activity（class 6003）で書く Sink を作る。成功と失敗は別の記録になる。
func NewOCSFWriter(w io.Writer) *Writer { return &Writer{w: w, ocsf: true} }

// WriteRollups はまとめを 1 回の書き込みで出す（途中で別の行が混ざらない）。
func (s *Writer) WriteRollups(_ context.Context, rs []Rollup) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, r := range rs {
		if !s.ocsf {
			if err := enc.Encode(r); err != nil {
				return err
			}
			continue
		}
		for _, v := range OCSF(r) {
			if err := enc.Encode(v); err != nil {
				return err
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.w.Write(buf.Bytes())
	return err
}

// Memory はまとめを覚えておく Sink。テストで使う。ゼロ値で使える。
type Memory struct {
	mu sync.Mutex
	rs []Rollup
}

// WriteRollups は rs を覚える。
func (m *Memory) WriteRollups(_ context.Context, rs []Rollup) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rs = append(m.rs, rs...)
	return nil
}

// Rollups は覚えたまとめを、書いた順に返す。
func (m *Memory) Rollups() []Rollup {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Rollup(nil), m.rs...)
}

// Tee は、まとめをすべての Sink に渡す（例：検知と SIEM）。1 つが失敗しても残りには渡し、エラーをまとめて返す。
func Tee(sinks ...Sink) Sink { return tee(sinks) }

type tee []Sink

func (t tee) WriteRollups(ctx context.Context, rs []Rollup) error {
	var errs []error
	for _, s := range t {
		errs = append(errs, s.WriteRollups(ctx, rs))
	}
	return errors.Join(errs...)
}
