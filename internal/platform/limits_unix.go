//go:build !windows

package platform

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// Constrain tightens a process that was just started.
// Core dumps are disabled so a crash cannot write heap secrets to disk.
// File size and open-file count are capped. Failures of the optional caps
// are ignored when the core-dump cap itself succeeded.
func Constrain(pid int) error {
	if pid <= 1 {
		return fmt.Errorf("pid refusé")
	}
	core := unix.Rlimit{Cur: 0, Max: 0}
	if err := unix.Prlimit(pid, unix.RLIMIT_CORE, &core, nil); err != nil {
		return fmt.Errorf("limite des core dumps: %w", err)
	}
	fsize := unix.Rlimit{Cur: 512 << 20, Max: 512 << 20}
	_ = unix.Prlimit(pid, unix.RLIMIT_FSIZE, &fsize, nil)
	nofile := unix.Rlimit{Cur: 1024, Max: 1024}
	_ = unix.Prlimit(pid, unix.RLIMIT_NOFILE, &nofile, nil)
	return nil
}
