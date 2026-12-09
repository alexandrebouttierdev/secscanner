package registry

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/alexandrebouttierdev/secscanner/internal/config"
	"github.com/alexandrebouttierdev/secscanner/internal/model"
)

func TestMissingBinaryIsUnavailable(t *testing.T) {
	cfg := config.Default()
	missing := filepath.Join(t.TempDir(), "gitleaks-absent")
	cfg.Engines.Gitleaks.Binary = missing
	cfg.Engines.Trivy.Binary = filepath.Join(t.TempDir(), "trivy-absent")
	cfg.Engines.Semgrep.Binary = filepath.Join(t.TempDir(), "semgrep-absent")
	cfg.Engines.Checkov.Binary = filepath.Join(t.TempDir(), "checkov-absent")
	infos := New(cfg).Detect(context.Background())
	if len(infos) != 4 {
		t.Fatalf("%d", len(infos))
	}
	for _, info := range infos {
		if info.Availability != model.AvailabilityUnavailable {
			t.Fatalf("%s %+v", info.Name, info)
		}
		if info.InstallHint == "" {
			t.Fatalf("hint manquant pour %s", info.Name)
		}
	}
}

func TestRefusesBinaryInsideTarget(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "trivy")
	contents := []byte("#!/bin/sh\n")
	if runtime.GOOS == "windows" {
		bin += ".exe"
		contents = []byte("MZ")
	}
	if err := os.WriteFile(bin, contents, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveBinary(bin, "trivy", dir); err == nil {
		t.Fatal("a binary inside the project must not be executed")
	}
}
