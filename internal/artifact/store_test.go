package artifact

import (
	"os"
	"strings"
	"testing"
)

func TestSaveDropsSecret(t *testing.T) {
	root := t.TempDir()
	raw := []byte(`{"RuleID":"aws-access-key","Secret":"AKIAIOSFODNN7EXAMPLE","File":"app.env"}`)
	saved, err := Save(root, "01234567-89ab-4def-8123-456789abcdef", "gitleaks", raw, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(saved.AbsolutePath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "AKIAIOSFODNN7EXAMPLE") {
		t.Fatal(string(b))
	}
	if saved.SHA256 == "" || saved.SizeBytes != int64(len(b)) {
		t.Fatalf("%+v", saved)
	}
}

func TestRejectsTraversal(t *testing.T) {
	if _, err := Save(t.TempDir(), "../etc", "gitleaks", []byte(`{}`), 1000); err == nil {
		t.Fatal("expected rejection")
	}
	if _, err := Save(t.TempDir(), "01234567-89ab-4def-8123-456789abcdef", "rm", []byte(`{}`), 1000); err == nil {
		t.Fatal("expected unknown engine rejection")
	}
}
