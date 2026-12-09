//go:build windows

package platform

import (
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// processHandle reads the Windows handle stored in os.Process.
// Go 1.22 keeps that field unexported. The prefix of os.Process is
// (Pid int, handle uintptr); this conversion reads only that prefix.
func processHandle(p *os.Process) windows.Handle {
	if p == nil {
		return 0
	}
	type layout struct {
		Pid    int
		handle uintptr
	}
	return windows.Handle((*layout)(unsafe.Pointer(p)).handle)
}

// ProcAttr starts a new process group and hides the console window.
func ProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP,
		HideWindow:    true,
	}
}

// Job wraps a Windows job object so descendants are killed together.
type Job struct {
	handle windows.Handle
}

// Tree tracks one engine process and, when the OS allows it, its job.
type Tree struct {
	proc *os.Process
	job  *Job
}

// Track assigns proc to a job object. If the assignment fails (the parent
// can already sit in a job), the tree still tracks the direct process.
func Track(proc *os.Process) (*Tree, error) {
	t := &Tree{proc: proc}
	if proc == nil {
		return t, nil
	}
	h, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return t, nil
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err = windows.SetInformationJobObject(
		h,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	); err != nil {
		_ = windows.CloseHandle(h)
		return t, nil
	}
	if err := windows.AssignProcessToJobObject(h, processHandle(proc)); err != nil {
		_ = windows.CloseHandle(h)
		return t, nil
	}
	t.job = &Job{handle: h}
	return t, nil
}

// Signal requests a console break. Not every child honors it; Kill is the
// guaranteed stop.
func (t *Tree) Signal() {
	if t == nil || t.proc == nil || t.proc.Pid <= 1 {
		return
	}
	_ = windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, uint32(t.proc.Pid))
}

// Kill stops the job when one exists, otherwise the direct process.
func (t *Tree) Kill() {
	if t == nil {
		return
	}
	if t.job != nil && t.job.handle != 0 {
		_ = windows.TerminateJobObject(t.job.handle, 1)
		return
	}
	if t.proc != nil {
		_ = t.proc.Kill()
	}
}

// Release closes the job handle. KILL_ON_JOB_CLOSE stops survivors.
func (t *Tree) Release() {
	if t == nil || t.job == nil || t.job.handle == 0 {
		return
	}
	_ = windows.CloseHandle(t.job.handle)
	t.job.handle = 0
}
