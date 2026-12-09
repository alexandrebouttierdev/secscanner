//go:build windows

package instance

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// Lock is an OS-level exclusive lock. Windows releases it when the last
// handle closes, including when the process crashes.
type Lock struct {
	file *os.File
}

// Acquire takes a non-blocking exclusive lock on the first byte.
func Acquire(path string) (*Lock, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("ouverture du verrou: %w", err)
	}
	var ol windows.Overlapped
	err = windows.LockFileEx(
		windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0,
		1,
		0,
		&ol,
	)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("une autre instance utilise déjà ce répertoire de données: %w", err)
	}
	return &Lock{file: f}, nil
}

// Release unlocks and closes.
func (l *Lock) Release() error {
	if l == nil || l.file == nil {
		return nil
	}
	var ol windows.Overlapped
	err := windows.UnlockFileEx(windows.Handle(l.file.Fd()), 0, 1, 0, &ol)
	cerr := l.file.Close()
	l.file = nil
	if err != nil {
		return err
	}
	return cerr
}
