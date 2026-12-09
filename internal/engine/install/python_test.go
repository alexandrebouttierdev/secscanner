package install

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestInstallPyMissingInterpreter(t *testing.T) {
	_, err := installPy(context.Background(), filepath.Join(t.TempDir(), "absent"), t.TempDir(), "semgrep", "1.2.3")
	if err == nil {
		t.Fatal("expected an error")
	}
}

func TestInstallPyWritesLauncherAfterPip(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stub interpreter is a shell script")
	}
	dir := t.TempDir()
	logPath := filepath.Join(dir, "args.log")
	python := filepath.Join(dir, "python3")
	body := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '" + strings.ReplaceAll(logPath, "'", "") + "'\nexit 0\n"
	if err := os.WriteFile(python, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	tools := filepath.Join(dir, "tools")
	got, err := installPy(context.Background(), python, tools, "semgrep", "1.188.0")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(got) != "semgrep" {
		t.Fatal(got)
	}
	script, err := os.ReadFile(got)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), "semgrep.console_scripts.entrypoint") || !strings.Contains(string(script), "PYTHONPATH") {
		t.Fatalf("launcher %s", script)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "semgrep==1.188.0") || !strings.Contains(string(logged), "--target") {
		t.Fatalf("log %s", logged)
	}
}
