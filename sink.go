package auditlog

import (
	"context"
	"io"
	"sync"
)

// Writer は、イベントを 1 行ずつの JSON（JSON Lines）で書く Sink。標準出力に出し、ログの収集の仕組みで SIEM に送る使い方を想定する。
type Writer struct {
	mu sync.Mutex
	w  io.Writer
}

// NewWriter は w に書く Sink を作る。
func NewWriter(w io.Writer) *Writer { return &Writer{w: w} }

// Write は 1 件を 1 回の書き込みで出す（途中で別の行が混ざらない）。
func (s *Writer) Write(_ context.Context, e Event) error {
	b, err := Marshal(e)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.w.Write(append(b, '\n'))
	return err
}

// Memory はイベントを覚えておく Sink。テストで使う。ゼロ値で使える。
type Memory struct {
	mu     sync.Mutex
	events []Event
}

// Write は e を覚える。
func (m *Memory) Write(_ context.Context, e Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, e)
	return nil
}

// Events は覚えたイベントを、書いた順に返す。
func (m *Memory) Events() []Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Event(nil), m.events...)
}
