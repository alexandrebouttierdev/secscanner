// Package artifact stores sanitized engine JSON outside the scanned project.
package artifact

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/alexandrebouttierdev/secscanner/internal/redact"
)

// Allow engines whose artifact file name is fixed. This blocks path traversal.
var allowed = map[string]string{
	"gitleaks":  "gitleaks.sanitized.json",
	"trivy":     "trivy.sanitized.json",
	"semgrep":   "semgrep.sanitized.json",
	"checkov":   "checkov.sanitized.json",
	"inventory": "inventory.sanitized.json",
}

// Saved is the file that was actually written.
type Saved struct {
	RelativePath string
	AbsolutePath string
	SHA256       string
	SizeBytes    int64
}

// Save redacts raw and writes it under root/scanID/engine.sanitized.json.
// root is the artifacts directory. scanID must be a generated id, not user text.
func Save(root, scanID, engine string, raw []byte, limit int64) (Saved, error) {
	name, ok := allowed[engine]
	if !ok {
		return Saved{}, fmt.Errorf("moteur inconnu pour un artefact: %s", engine)
	}
	if err := safeID(scanID); err != nil {
		return Saved{}, err
	}
	clean, err := redact.JSON(raw)
	if err != nil {
		return Saved{}, fmt.Errorf("assainissement %s: %w", engine, err)
	}
	if int64(len(clean)) > limit {
		return Saved{}, fmt.Errorf("artefact %s trop volumineux (%d octets)", engine, len(clean))
	}
	if redact.HasSecret(string(clean)) {
		return Saved{}, fmt.Errorf("artefact %s contient encore une forme de secret reconnue", engine)
	}
	dir := filepath.Join(root, scanID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Saved{}, err
	}
	abs := filepath.Join(dir, name)
	rel := filepath.Join(scanID, name)
	if err := os.WriteFile(abs, clean, 0o600); err != nil {
		return Saved{}, err
	}
	sum := sha256.Sum256(clean)
	return Saved{
		RelativePath: filepath.ToSlash(rel),
		AbsolutePath: abs,
		SHA256:       hex.EncodeToString(sum[:]),
		SizeBytes:    int64(len(clean)),
	}, nil
}

func safeID(id string) error {
	if id == "" || strings.Contains(id, "..") || strings.ContainsAny(id, `/\`) {
		return fmt.Errorf("identifiant de scan invalide")
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
		default:
			return fmt.Errorf("identifiant de scan invalide")
		}
	}
	return nil
}
