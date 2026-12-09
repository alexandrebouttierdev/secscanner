package discovery

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInspectDoesNotRequireExecution(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.test/app\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "deploy"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "deploy", "main.tf"), []byte("# example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A script left in the tree must not be executed; Inspect only lists names.
	if err := os.WriteFile(filepath.Join(root, "run.sh"), []byte("#!/bin/sh\nexit 99\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	d, err := Inspect(root)
	if err != nil {
		t.Fatal(err)
	}
	if !has(d.Languages, "Go") {
		t.Fatalf("languages %+v", d.Languages)
	}
	if !has(d.Manifests, "go.mod") {
		t.Fatalf("manifests %+v", d.Manifests)
	}
	if !hasSuffix(d.IaC, "main.tf") {
		t.Fatalf("iac %+v", d.IaC)
	}
}

func TestReadGit(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".git", "refs", "heads"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git", "refs", "heads", "main"), []byte("0123456789abcdef0123456789abcdef01234567\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	g := ReadGit(root)
	if g.Branch != "main" || g.Commit == "" {
		t.Fatalf("%+v", g)
	}
}

func has(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

func hasSuffix(ss []string, suf string) bool {
	for _, s := range ss {
		if len(s) >= len(suf) && s[len(s)-len(suf):] == suf {
			return true
		}
	}
	return false
}
