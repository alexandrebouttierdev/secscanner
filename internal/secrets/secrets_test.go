package secrets

import (
	"context"
	"testing"
)

func TestEnvFallbackOffByDefault(t *testing.T) {
	t.Setenv("SECSCANNER_SECRET_TRIVY_TOKEN", "not-a-real-token")
	m := New(nil, false)
	if _, err := m.Get(context.Background(), "trivy_token"); err == nil {
		t.Fatal("env fallback must stay disabled unless configured")
	}
}

func TestEnvFallbackWhenAllowed(t *testing.T) {
	t.Setenv("SECSCANNER_SECRET_TRIVY_TOKEN", "not-a-real-token")
	m := New(nil, true)
	got, err := m.Get(context.Background(), "trivy_token")
	if err != nil {
		t.Fatal(err)
	}
	if got != "not-a-real-token" {
		t.Fatal(got)
	}
}

func TestRejectsOddAccount(t *testing.T) {
	m := New(nil, true)
	if _, err := m.Get(context.Background(), "a b"); err == nil {
		t.Fatal("expected invalid account")
	}
}
