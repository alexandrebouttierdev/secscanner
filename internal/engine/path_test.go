package engine

import (
	"path/filepath"
	"runtime"
	"testing"
)

func TestRelKeepsProjectPathAndDropsOutside(t *testing.T) {
	root := filepath.Join(string(filepath.Separator), "work", "infra")
	if runtime.GOOS == "windows" {
		root = filepath.Join(`C:\work`, "infra")
	}
	inside := filepath.Join(root, "main.tf")
	if got := Rel(root, inside); got != "main.tf" {
		t.Fatalf("inside %q", got)
	}
	outside := filepath.Join(string(filepath.Separator), "secret", "id_rsa")
	if runtime.GOOS == "windows" {
		outside = `C:\secret\id_rsa`
	}
	if got := Rel(root, outside); got != "id_rsa" {
		t.Fatalf("outside %q", got)
	}
}

func TestRelCheckovLeadingSlash(t *testing.T) {
	root := filepath.Join(string(filepath.Separator), "work", "infra")
	if got := Rel(root, "/main.tf"); got != "main.tf" {
		t.Fatalf("checkov path %q", got)
	}
}
