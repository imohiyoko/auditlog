package extapi

import (
	"errors"
	"syscall"
)

const errSharingViolation = syscall.Errno(32)

// tryLock は、ほかから開けない指定（共有なし）でファイルを開く。
func tryLock(path string) (unlock func(), busy bool, err error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, false, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, errors.Is(err, errSharingViolation), err
	}
	return func() { _ = syscall.CloseHandle(h) }, false, nil
}
