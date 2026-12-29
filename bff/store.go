package bff

import (
	"context"
	"errors"
	"sync"
	"time"
)

// ErrNotFound は、保存先にセッションが無いこと。
var ErrNotFound = errors.New("bff: session not found")

// Record は保存先に置く 1 つのセッション。トークンなどの中身は Data に封をして入れるので、保存先は中身を読めない。
type Record struct {
	// Key はセッションの Cookie の値の SHA-256（16 進）。Cookie の値そのものは保存しない。
	Key string
	// Subject と SID は、Back-Channel Logout で消すときに引く。
	Subject string
	SID     string
	// Expires を過ぎたら使わない。保存先は消してよい。
	Expires time.Time
	// Data は封をした中身。
	Data []byte
}

// Store はセッションの保存先。複数のプロセスで動かすなら、共有の保存先（データベースなど）を実装する。
type Store interface {
	// Put は Key のセッションを作るか、置き換える。
	Put(ctx context.Context, r Record) error
	// Get は Key のセッションを返す。無ければ ErrNotFound。
	Get(ctx context.Context, key string) (Record, error)
	// Delete は Key のセッションを消す。無くてもエラーにしない。
	Delete(ctx context.Context, key string) error
	// DeleteBy は、sid が空でなければその sid の、空なら subject のセッションを、すべて消す。
	DeleteBy(ctx context.Context, subject, sid string) error
}

// Replacer は、セッションがまだあるときだけ置き換えられる Store。更新の途中でログアウトしたセッションを作り直さないために、
// 確かめて置き換えるまでを 1 つの操作で行う（SQL なら UPDATE … WHERE key = …）。Store が実装していなければ、
// Get で確かめてから Put する（その間のログアウトは止められない）。
type Replacer interface {
	// Replace は Key のセッションを置き換える。無ければ ErrNotFound。
	Replace(ctx context.Context, r Record) error
}

// MemoryStore はプロセスのメモリーに置く保存先。再起動で消え、プロセスをまたいで共有しない。
type MemoryStore struct {
	mu sync.Mutex
	m  map[string]Record
}

// NewMemoryStore は MemoryStore を作る。
func NewMemoryStore() *MemoryStore { return &MemoryStore{m: map[string]Record{}} }

func (s *MemoryStore) Put(_ context.Context, r Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, v := range s.m { // 期限を過ぎたものを片付ける
		if !now.Before(v.Expires) {
			delete(s.m, k)
		}
	}
	s.m[r.Key] = r
	return nil
}

// Replace はまだあるセッションだけを置き換える（Replacer）。
func (s *MemoryStore) Replace(_ context.Context, r Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[r.Key]; !ok {
		return ErrNotFound
	}
	s.m[r.Key] = r
	return nil
}

func (s *MemoryStore) Get(_ context.Context, key string) (Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.m[key]
	if !ok {
		return Record{}, ErrNotFound
	}
	return r, nil
}

func (s *MemoryStore) Delete(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, key)
	return nil
}

func (s *MemoryStore) DeleteBy(_ context.Context, subject, sid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.m {
		if (sid != "" && v.SID == sid) || (sid == "" && subject != "" && v.Subject == subject) {
			delete(s.m, k)
		}
	}
	return nil
}
