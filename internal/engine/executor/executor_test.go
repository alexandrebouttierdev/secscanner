package executor

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if os.Getenv("SECSCANNER_HELPER") == "" {
		os.Exit(m.Run())
		return
	}
	switch os.Getenv("SECSCANNER_HELPER") {
	case "sleep":
		time.Sleep(30 * time.Second)
	case "flood":
		buf := strings.Repeat("A", 1024)
		for i := 0; i < 64; i++ {
			_, _ = os.Stdout.WriteString(buf)
		}
	default:
		_, _ = os.Stdout.WriteString("ok")
	}
}

func helperEnv(mode string) []string {
	return []string{"SECSCANNER_HELPER=" + mode}
}

func TestCancelStopsProcess(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		time.Sleep(200 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	res, err := Run(ctx, Request{
		Binary:      os.Args[0],
		Env:         helperEnv("sleep"),
		Grace:       300 * time.Millisecond,
		OutputLimit: 1024,
		Dir:         t.TempDir(),
	})
	if err == nil {
		t.Fatal("expected cancellation error")
	}
	if !res.Cancelled {
		t.Fatal("expected cancelled result")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("cancel took too long: %s", time.Since(start))
	}
}

func TestOutputLimit(t *testing.T) {
	res, err := Run(context.Background(), Request{
		Binary:      os.Args[0],
		Env:         helperEnv("flood"),
		Grace:       time.Second,
		OutputLimit: 2048,
		Dir:         filepath.Dir(os.Args[0]),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated {
		t.Fatal("expected truncation")
	}
	if len(res.Stdout) > 2048 {
		t.Fatalf("stdout %d", len(res.Stdout))
	}
}

func TestRejectsRelativeBinary(t *testing.T) {
	if _, err := Run(context.Background(), Request{Binary: "gitleaks"}); err == nil {
		t.Fatal("relative binary must be rejected")
	}
}

func TestShebangNamesTheInterpreter(t *testing.T) {
	dir := t.TempDir()
	interp := filepath.Join(dir, "python3")
	if err := os.WriteFile(interp, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "semgrep")
	if err := os.WriteFile(script, []byte("#!"+interp+"\nprint(1)\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, ok := shebang(script)
	if !ok || got != interp {
		t.Fatalf("shebang %q %v", got, ok)
	}
	bin, args := launch(script, []string{"--version"})
	if runtime.GOOS == "windows" {
		if bin != interp || len(args) != 2 || args[0] != script {
			t.Fatalf("launch %s %v", bin, args)
		}
		return
	}
	if bin != script || len(args) != 1 || args[0] != "--version" {
		t.Fatalf("launch %s %v", bin, args)
	}
}
