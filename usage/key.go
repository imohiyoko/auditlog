package usage

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
)

// LoadOrCreateKey は鍵（Options.PrefixKey や baseline.New の鍵）をファイルから読む。無ければ 32 バイトの鍵を作り、
// 本人だけが読めるファイル（0600）に base64 で書く。鍵を変えると、範囲の HMAC やいつもの値と合わなくなるので、
// 再起動しても同じファイルを使う。
func LoadOrCreateKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) { // 同時に作られた
			return LoadOrCreateKey(path)
		}
		if err != nil {
			return nil, err
		}
		_, werr := f.WriteString(base64.StdEncoding.EncodeToString(key) + "\n")
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return nil, werr
		}
		return key, nil
	}
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(key) < 16 {
		return nil, fmt.Errorf("usage: %s は 16 バイト以上の鍵（base64）ではない", path)
	}
	return key, nil
}
