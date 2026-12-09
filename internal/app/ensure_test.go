package app

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/alexandrebouttierdev/secscanner/internal/config"
)

func TestEnsureSkipsEnginesThatAreAlreadyPresent(t *testing.T) {
	dir := t.TempDir()
	switch runtime.GOOS {
	case "windows":
		t.Setenv("AppData", dir)
	case "darwin":
		t.Setenv("HOME", filepath.Join(dir, "home"))
	default:
		t.Setenv("XDG_CONFIG_HOME", dir)
	}
	svc, err := Open()
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	cfg := svc.Config()
	for _, set := range []*config.EngineConfig{
		&cfg.Engines.Gitleaks,
		&cfg.Engines.Trivy,
		&cfg.Engines.Semgrep,
		&cfg.Engines.Checkov,
	} {
		bin := filepath.Join(t.TempDir(), "engine")
		if runtime.GOOS == "windows" {
			bin += ".exe"
		}
		if err := os.WriteFile(bin, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
		set.Binary = bin
	}
	if err := svc.UpdateConfig(cfg); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	n, err := svc.EnsureEngines(ctx)
	if err != nil || n != 0 {
		t.Fatalf("installed %d err %v", n, err)
	}
}
