//go:build windows

package platform

// Constrain is a no-op on Windows. The job object already kills the tree
// when the handle is released, and core-dump files are not produced the
// Unix way. The environment is still scrubbed by the executor.
func Constrain(pid int) error { return nil }
