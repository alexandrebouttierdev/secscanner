package secrets

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type memStore struct{ m map[string]string }

func (m *memStore) Get(_ context.Context, account string) (string, error) {
	v, ok := m.m[account]
	if !ok {
		return "", os.ErrNotExist
	}
	return v, nil
}
func (m *memStore) Put(_ context.Context, account, secret string) error {
	if m.m == nil {
		m.m = map[string]string{}
	}
	m.m[account] = secret
	return nil
}
func (m *memStore) Delete(_ context.Context, account string) error {
	delete(m.m, account)
	return nil
}

func TestVaultRoundTripLeavesCiphertextOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.json")
	store := &memStore{}
	v, err := OpenVault(context.Background(), path, store)
	if err != nil {
		t.Fatal(err)
	}
	const secret = "valeur-locale-seulement"
	if err := v.Put("registry-token", secret); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), secret) {
		t.Fatalf("plaintext in vault file: %s", body)
	}
	got, err := v.Get("registry-token")
	if err != nil || got != secret {
		t.Fatalf("got %q err %v", got, err)
	}
	v2, err := OpenVault(context.Background(), path, store)
	if err != nil {
		t.Fatal(err)
	}
	got, err = v2.Get("registry-token")
	if err != nil || got != secret {
		t.Fatalf("reopen %q err %v", got, err)
	}
}

func TestVaultRefusesOrphanFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.json")
	if err := os.WriteFile(path, []byte(`{"v":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenVault(context.Background(), path, &memStore{}); err == nil {
		t.Fatal("expected refusal when the key is missing and the file exists")
	}
}
