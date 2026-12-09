//go:build darwin

package platform

import "golang.org/x/sys/unix"

func init() {
	// macOS has no prlimit. A core-dump limit of zero is inherited by
	// every process this binary starts, which keeps crash dumps from
	// writing heap secrets. File-size and descriptor caps stay Linux-only.
	core := unix.Rlimit{Cur: 0, Max: 0}
	_ = unix.Setrlimit(unix.RLIMIT_CORE, &core)
}

// Constrain reports success. The core-dump cap is already on this process
// and therefore on its children. Go cannot change another process's limits here.
func Constrain(pid int) error { return nil }
