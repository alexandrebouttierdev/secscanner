//go:build !windows

package instance

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// Lock is an OS-level exclusive lock on the data directory.
// The kernel releases it when the process exits, including after a crash,
// so a stale lock file cannot block the next start by itself.
type Lock struct {
	file *os.File
}

// Acquire takes a non-blocking exclusive flock.
func Acquire(path string) (*Lock, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("ouverture du verrou: %w", err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("une autre instance utilise déjà ce répertoire de données: %w", err)
	}
	return &Lock{file: f}, nil
}

// Release unlocks and closes. Safe to call on nil.
func (l *Lock) Release() error {
	if l == nil || l.file == nil {
		return nil
	}
	err := unix.Flock(int(l.file.Fd()), unix.LOCK_UN)
	cerr := l.file.Close()
	l.file = nil
	if err != nil {
		return err
	}
	return cerr
}
