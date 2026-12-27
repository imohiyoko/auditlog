package baseline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
)

// DirStore はいつもの値を 1 つのディレクトリーに 1 行 1 ファイルで置く Store。データベースを持たない小さなサービスが、
// 1 つのプロセスで検知を動かすときに使う。ファイルの名前はキーの SHA-256 で、主体の ID はファイルの名前に出ない。
// 書き込みは同期した一時ファイルからの置き換えで、途中で落ちても前の行か新しい行のどちらかが残る（ディレクトリは同期しないので、電源断の直後は前の行に戻ることがある）。
type DirStore struct {
	Dir string
}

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

func (s DirStore) Save(_ context.Context, key string, value []byte) error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(s.Dir, ".tmp-*")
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
		werr = os.Rename(f.Name(), s.path(key))
	}
	if werr != nil {
		os.Remove(f.Name())
	}
	return werr
}

func (s DirStore) Delete(_ context.Context, key string) error {
	err := os.Remove(s.path(key))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
