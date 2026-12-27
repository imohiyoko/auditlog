//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd || windows)

package extapi

import "errors"

func tryLock(string) (func(), bool, error) {
	return nil, false, errors.New("extapi: DirStore is not supported on this platform")
}
