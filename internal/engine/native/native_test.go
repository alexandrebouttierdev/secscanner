package native

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanReportsNamesWithoutReadingSecrets(t *testing.T) {
	dir := t.TempDir()
	secret := "AKIAIOSFODNN7EXAMPLE"
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("AWS_KEY="+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env.example"), []byte("placeholder"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "id_rsa"), []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "app"), 0o700); err != nil {
		t.Fatal(err)
	}
	docker := "FROM scratch\nUSER root\n"
	if err := os.WriteFile(filepath.Join(dir, "app", "Dockerfile"), []byte(docker), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, raw, err := Adapter{}.Scan(dir, 100)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), secret) || strings.Contains(string(raw), "FROM scratch") {
		t.Fatalf("file contents leaked: %s", raw)
	}
	rules := map[string]string{}
	for _, f := range findings {
		rules[f.RuleID] = f.FilePath
		if !f.Matchable || f.Fingerprint == "" {
			t.Fatalf("unmatchable %+v", f)
		}
	}
	if rules["committed-dotenv"] != ".env" {
		t.Fatalf("dotenv %+v", rules)
	}
	if _, ok := rules["private-key-filename"]; !ok {
		t.Fatal("missing key filename")
	}
	if rules["dockerfile-user-root"] != "app/Dockerfile" {
		t.Fatalf("dockerfile %+v", rules)
	}
	if _, ok := rules["committed-dotenv"]; ok && strings.Contains(rules["committed-dotenv"], "example") {
		t.Fatal("example env should not be a finding")
	}
}

func TestDockerfileWithoutUser(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM scratch\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, _, err := Adapter{}.Scan(dir, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].RuleID != "dockerfile-no-user" {
		t.Fatalf("%+v", findings)
	}
}
