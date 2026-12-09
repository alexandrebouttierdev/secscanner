//go:build !windows

package platform

import (
	"os"
	"syscall"
)

// ProcAttr places the child in its own process group so a cancellation
// can signal every descendant, not only the process we started.
func ProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}

// Tree is the process group started for one engine.
type Tree struct {
	proc *os.Process
}

// Track records the child. On Unix the process group is created by ProcAttr.
func Track(proc *os.Process) (*Tree, error) {
	return &Tree{proc: proc}, nil
}

// Signal asks the group to exit.
func (t *Tree) Signal() {
	if t == nil || t.proc == nil || t.proc.Pid <= 1 {
		return
	}
	_ = syscall.Kill(-t.proc.Pid, syscall.SIGTERM)
}

// Kill forces the group to exit.
func (t *Tree) Kill() {
	if t == nil || t.proc == nil || t.proc.Pid <= 1 {
		return
	}
	_ = syscall.Kill(-t.proc.Pid, syscall.SIGKILL)
}

// Release frees tracking state. The group is not killed here: callers
// Kill only on cancellation, after the grace period.
func (t *Tree) Release() {}
