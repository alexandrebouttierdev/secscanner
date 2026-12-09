package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDefaultIsValid(t *testing.T) {
	c := Default()
	if err := Validate(&c); err != nil {
		t.Fatal(err)
	}
	if c.Comparison.MaxAttempts != 3 {
		t.Fatal("max attempts is a fixed decision")
	}
	b := c.Backoff()
	if len(b) != 3 || b[0] != 0 || b[1] != 5*time.Second || b[2] != 15*time.Second {
		t.Fatalf("backoff %+v", b)
	}
}

func TestRejectsUnknownFieldAndKeepsPreviousFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	original := Default()
	if err := Save(path, original); err != nil {
		t.Fatal(err)
	}
	bad := []byte("version: 1\nnot_a_field: true\n")
	if err := os.WriteFile(path, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected invalid configuration")
	}
	// Load must not have replaced the invalid file with a silent default.
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "not_a_field") {
		t.Fatal("invalid file was overwritten")
	}
}

func TestRejectsAttemptOverrideAndUnsafeBinary(t *testing.T) {
	c := Default()
	c.Comparison.MaxAttempts = 9
	if err := Validate(&c); err == nil {
		t.Fatal("max attempts cannot change")
	}
	c = Default()
	c.Engines.Gitleaks.Binary = "gitleaks"
	if err := Validate(&c); err == nil {
		t.Fatal("relative binary must be rejected")
	}
	c = Default()
	c.Engines.Semgrep.Rules = "--config"
	if err := Validate(&c); err == nil {
		t.Fatal("rules must not look like a flag")
	}
}

func TestAtomicSaveRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	c := Default()
	c.Scan.MaxConcurrency = 3
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Scan.MaxConcurrency != 3 {
		t.Fatalf("got %d", loaded.Scan.MaxConcurrency)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "30m0s") {
		t.Fatalf("durations should be readable:\n%s", raw)
	}
}
