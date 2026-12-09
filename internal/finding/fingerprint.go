// Package finding builds stable fingerprints and normalizes severities.
package finding

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Hash returns a hex SHA-256 of parts separated by NUL bytes.
// The digest is the fingerprint. The source secret is not recoverable
// from it and must not be stored beside it.
func Hash(parts ...string) string {
	h := sha256.New()
	for i, p := range parts {
		if i > 0 {
			_, _ = h.Write([]byte{0})
		}
		_, _ = h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// SecretMaterial hashes secret bytes so two observations of the same
// secret share a fingerprint without the secret being stored.
func SecretMaterial(secret string) string {
	secret = strings.TrimSpace(secret)
	if secret == "" || secret == "[REDACTED]" {
		return ""
	}
	return Hash("material", secret)
}
