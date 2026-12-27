package extapi

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Store は、封をした認証情報の保存先。データベースを使うサービスは、自分の表で実装する。
type Store interface {
	// Load は key の値を返す。無ければ nil。
	Load(ctx context.Context, key string) ([]byte, error)
	// Update は key の値を fn の結果に置き換える。fn が nil を返せば消し、エラーを返せば変えずにそのエラーを返す。
	//
	// 同じ key の Update は、ほかのプロセスの分も含めて1つずつ行い、fn には前の Update の結果を渡すこと
	// （データベースなら行か advisory lock を取ってから読む）。fn の中で相手からトークンを取り直すので、同時に動くと、
	// 一度しか使えないリフレッシュトークンを2回使って接続が切れる。
	Update(ctx context.Context, key string, fn func(cur []byte) ([]byte, error)) error
}

// record は1つの接続について保存するもの。
type record struct {
	App   App    `json:"app,omitzero"`
	Token *token `json:"token,omitempty"`
}

// errKeep は、update で何も変えないことを表す。
var errKeep = errors.New("extapi: keep")

func (c *Client) key() string { return c.cfg.Service.Name + "/" + c.cfg.Account }

func (c *Client) open(b []byte) (r record, err error) {
	if b == nil {
		return r, nil
	}
	p, err := c.seal.open(b, []byte(c.key()))
	if err != nil {
		return r, c.errorf("cannot open the saved credentials (was Key changed?): %w", err)
	}
	return r, json.Unmarshal(p, &r)
}

func (c *Client) load(ctx context.Context) (record, error) {
	b, err := c.cfg.Store.Load(ctx, c.key())
	if err != nil {
		return record{}, err
	}
	return c.open(b)
}

func (c *Client) update(ctx context.Context, fn func(*record) error) error {
	err := c.cfg.Store.Update(ctx, c.key(), func(cur []byte) ([]byte, error) {
		r, err := c.open(cur)
		if err != nil {
			return nil, err
		}
		if err := fn(&r); err != nil {
			return nil, err
		}
		if r == (record{}) {
			return nil, nil
		}
		b, err := json.Marshal(r)
		if err != nil {
			return nil, err
		}
		return c.seal.seal(b, []byte(c.key())), nil
	})
	if errors.Is(err, errKeep) {
		return nil
	}
	return err
}

// sealer は AES-256-GCM で封をする。ad（接続の key）を結び付けるので、別の接続の値と入れ替えても開けない。
type sealer struct{ aead cipher.AEAD }

func newSealer(key []byte) (sealer, error) {
	if len(key) != 32 {
		return sealer{}, errors.New("extapi: Key must be 32 bytes")
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return sealer{}, err
	}
	a, err := cipher.NewGCM(b)
	return sealer{a}, err
}

func (s sealer) seal(plain, ad []byte) []byte {
	nonce := make([]byte, s.aead.NonceSize())
	_, _ = rand.Read(nonce)
	return s.aead.Seal(nonce, nonce, plain, ad)
}

func (s sealer) open(sealed, ad []byte) ([]byte, error) {
	n := s.aead.NonceSize()
	if len(sealed) < n {
		return nil, errors.New("the value is too short")
	}
	return s.aead.Open(nil, sealed[:n], sealed[n:], ad)
}

// MemoryStore はプロセスのメモリーに置く Store。再起動で消える。テスト用。
type MemoryStore struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (s *MemoryStore) Load(_ context.Context, key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[key], nil
}

func (s *MemoryStore) Update(_ context.Context, key string, fn func([]byte) ([]byte, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next, err := fn(s.m[key])
	if err != nil {
		return err
	}
	if s.m == nil {
		s.m = map[string][]byte{}
	}
	if next == nil {
		delete(s.m, key)
	} else {
		s.m[key] = next
	}
	return nil
}

// DirStore は1つのディレクトリーに、接続ごとに1ファイルで置く Store。1台の機械で使うコマンドや小さなサービスに使う。
// 同じ機械の複数のプロセスから使える。ネットワーク越しのディレクトリーには置かないこと（ロックが効かないことがある）。
type DirStore struct{ Dir string }

func (s DirStore) path(key string) string {
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(s.Dir, hex.EncodeToString(sum[:]))
}

func (s DirStore) Load(_ context.Context, key string) ([]byte, error) {
	b, err := os.ReadFile(s.path(key))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

func (s DirStore) Update(ctx context.Context, key string, fn func([]byte) ([]byte, error)) error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	unlock, err := s.lock(ctx, s.path(key)+".lock")
	if err != nil {
		return err
	}
	defer unlock()
	cur, err := s.Load(ctx, key)
	if err != nil {
		return err
	}
	next, err := fn(cur)
	if err != nil {
		return err
	}
	if next == nil {
		if err := os.Remove(s.path(key)); !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return s.write(s.path(key), next)
}

// write は、書き終えた一時ファイルで置き換える。途中で落ちても、前の値か新しい値のどちらかが残る。
func (s DirStore) write(path string, value []byte) error {
	f, err := os.CreateTemp(s.Dir, ".tmp-*") // 0600 で作られる
	if err != nil {
		return err
	}
	_, werr := f.Write(value)
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		// Windows では、ほかのプロセスが読んでいる間は置き換えられないことがある。取り直したトークンを失わないように、少し待って試す
		for i := 0; ; i++ {
			if werr = os.Rename(f.Name(), path); werr == nil || i == 20 {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	if werr != nil {
		_ = os.Remove(f.Name())
	}
	return werr
}

// lock は、ほかのプロセスが持っていれば空くまで待つ。プロセスが落ちれば OS が外す。
func (s DirStore) lock(ctx context.Context, path string) (func(), error) {
	for {
		unlock, busy, err := tryLock(path)
		if err == nil || !busy {
			return unlock, err
		}
		t := time.NewTimer(50 * time.Millisecond)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
}
