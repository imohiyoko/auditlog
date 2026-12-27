package usage

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// LoadOrCreateKey は鍵（Options.PrefixKey や baseline.New の鍵）をファイルから読む。無ければ 32 バイトの鍵を作り、
// 本人だけが読めるファイル（0600）に base64 で書く。鍵を変えると、範囲の HMAC やいつもの値と合わなくなるので、
// 再起動しても同じファイルを使う。
func LoadOrCreateKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return createKey(path)
	}
	if err != nil {
		return nil, err
	}
	return decodeKey(path, b)
}

// createKey は書き終えた一時ファイルを、上書きしないリンクで path に置く。途中で落ちても、
// 書きかけの鍵が path に残らない。ほかの呼び出しが先に置いていれば、その鍵を読む。
func createKey(path string) ([]byte, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".key-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return nil, err
	}
	_, werr := f.WriteString(base64.StdEncoding.EncodeToString(key) + "\n")
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return nil, werr
	}
	if err := os.Link(f.Name(), path); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		b, err := os.ReadFile(path) // 同時に作られた。読めなければ（壊れたリンクなど）そのまま返す
		if err != nil {
			return nil, err
		}
		return decodeKey(path, b)
	}
	return key, nil
}

func decodeKey(path string, b []byte) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(key) < 16 {
		return nil, fmt.Errorf("usage: %s は 16 バイト以上の鍵（base64）ではない", path)
	}
	return key, nil
}
