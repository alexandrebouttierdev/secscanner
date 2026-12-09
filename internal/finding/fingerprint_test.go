package finding

import "testing"

func TestHashStableAndSeparated(t *testing.T) {
	a := Hash("gitleaks", "secret", "rule", "a/b")
	b := Hash("gitleaks", "secret", "rule", "a/b")
	if a != b {
		t.Fatal("fingerprint must be stable")
	}
	if Hash("gitleaks", "secret", "rule", "a/c") == a {
		t.Fatal("path must participate")
	}
	if Hash("trivy", "secret", "rule", "a/b") == a {
		t.Fatal("engine must participate; engines are never merged")
	}
	// "ab"+"c" must not collide with "a"+"bc"
	if Hash("ab", "c") == Hash("a", "bc") {
		t.Fatal("separator collision")
	}
}

func TestSecretNotEmbedded(t *testing.T) {
	secret := "AKIAIOSFODNN7EXAMPLE"
	fp := Hash("gitleaks", "secret", "aws", SecretMaterial(secret))
	if len(fp) != 64 {
		t.Fatalf("len %d", len(fp))
	}
	if contains(fp, secret) {
		t.Fatal("secret leaked into fingerprint")
	}
	if SecretMaterial("") != "" || SecretMaterial("[REDACTED]") != "" {
		t.Fatal("empty or already redacted material is not matchable")
	}
}

func contains(s, sub string) bool {
	return len(sub) > 0 && len(s) >= len(sub) && (s == sub || len(s) > 0 && stringIndex(s, sub) >= 0)
}

func stringIndex(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
