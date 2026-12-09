// Package executor runs external engines without a shell.
package executor

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/alexandrebouttierdev/secscanner/internal/platform"
)

// Request is one process invocation. Args are passed as a list.
// Binary must already be an absolute path outside the scanned project.
type Request struct {
	Binary      string
	Args        []string
	Dir         string
	Env         []string
	Grace       time.Duration
	OutputLimit int64
}

// Result is the captured outcome. Stdout and stderr are truncated to the limit.
type Result struct {
	Stdout    []byte
	Stderr    []byte
	ExitCode  int
	Truncated bool
	Cancelled bool
	Duration  time.Duration
}

// Run starts the process and returns when it exits or the context is cancelled.
// Cancellation signals the process tree, waits Grace, then kills it.
func Run(ctx context.Context, req Request) (Result, error) {
	if req.Binary == "" {
		return Result{}, fmt.Errorf("binaire manquant")
	}
	if !filepath.IsAbs(req.Binary) {
		return Result{}, fmt.Errorf("le binaire doit être un chemin absolu")
	}
	for _, a := range req.Args {
		if containsNUL(a) {
			return Result{}, fmt.Errorf("argument invalide")
		}
	}
	if req.Grace <= 0 {
		req.Grace = 5 * time.Second
	}
	if req.OutputLimit <= 0 {
		req.OutputLimit = 10 * 1024 * 1024
	}

	bin, args := launch(req.Binary, req.Args)
	cmd := exec.Command(bin, args...)
	cmd.SysProcAttr = platform.ProcAttr()
	if req.Dir != "" {
		cmd.Dir = req.Dir
	}
	if req.Env != nil {
		cmd.Env = req.Env
	} else {
		cmd.Env = platform.ScrubEnv(os.Environ())
	}
	stdout := &limited{max: req.OutputLimit}
	stderr := &limited{max: req.OutputLimit}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	started := time.Now()
	if err := cmd.Start(); err != nil {
		return Result{}, fmt.Errorf("démarrage: %w", err)
	}
	_ = platform.Constrain(cmd.Process.Pid)
	tree, err := platform.Track(cmd.Process)
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return Result{}, err
	}
	defer tree.Release()

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	var cancelled bool
	var waitErr error
	select {
	case waitErr = <-done:
	case <-ctx.Done():
		cancelled = true
		tree.Signal()
		timer := time.NewTimer(req.Grace)
		select {
		case waitErr = <-done:
			timer.Stop()
		case <-timer.C:
			tree.Kill()
			waitErr = <-done
		}
	}

	res := Result{
		Stdout:    stdout.Bytes(),
		Stderr:    stderr.Bytes(),
		Truncated: stdout.truncated || stderr.truncated,
		Cancelled: cancelled || ctx.Err() != nil,
		Duration:  time.Since(started),
		ExitCode:  exitCode(waitErr),
	}
	if cancelled {
		return res, context.Cause(ctx)
	}
	return res, nil
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

func containsNUL(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == 0 {
			return true
		}
	}
	return false
}

type limited struct {
	buf       bytes.Buffer
	n         int64
	max       int64
	truncated bool
}

func (l *limited) Write(p []byte) (int, error) {
	if l.n >= l.max {
		l.truncated = true
		return len(p), nil
	}
	remain := l.max - l.n
	if int64(len(p)) > remain {
		_, _ = l.buf.Write(p[:remain])
		l.n += remain
		l.truncated = true
		return len(p), nil
	}
	_, _ = l.buf.Write(p)
	l.n += int64(len(p))
	return len(p), nil
}

func (l *limited) Bytes() []byte { return l.buf.Bytes() }

// launch starts the binary directly. On Windows, a shebang line names the
// interpreter, which is executed with the script as its first argument.
// That replaces the kernel behavior Unix already provides, without a shell.
func launch(binary string, args []string) (string, []string) {
	if runtime.GOOS != "windows" {
		return binary, args
	}
	interp, ok := shebang(binary)
	if !ok {
		return binary, args
	}
	return interp, append([]string{binary}, args...)
}

func shebang(path string) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	line, err := bufio.NewReader(f).ReadString('\n')
	if err != nil && line == "" {
		return "", false
	}
	line = strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(line, "#!") {
		return "", false
	}
	interp := strings.TrimSpace(strings.TrimPrefix(line, "#!"))
	if interp == "" || strings.ContainsRune(interp, 0) || !filepath.IsAbs(interp) {
		return "", false
	}
	return interp, true
}

// Look is a tiny wrapper so tests can point at a fake binary.
func Look(configured, name string) (string, error) {
	if configured != "" {
		if _, err := os.Stat(configured); err != nil {
			return "", fmt.Errorf("binaire %s introuvable: %w", name, err)
		}
		return configured, nil
	}
	p, err := exec.LookPath(name)
	if err != nil {
		return "", err
	}
	return p, nil
}
