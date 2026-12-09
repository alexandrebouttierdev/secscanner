// Package native is the built-in inventory engine.
// It reports filenames and Dockerfile USER lines. It does not read secret
// files and it does not store file contents.
package native

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/alexandrebouttierdev/secscanner/internal/config"
	"github.com/alexandrebouttierdev/secscanner/internal/finding"
	"github.com/alexandrebouttierdev/secscanner/internal/model"
)

const (
	maxFiles = 20000
	maxDepth = 12
)

// Adapter implements the engine contract and scans without an external binary.
type Adapter struct{}

func (Adapter) Name() string          { return "inventory" }
func (Adapter) Domain() string        { return "inventaire" }
func (Adapter) DefaultBinary() string { return "" }
func (Adapter) VersionArgs() []string { return nil }
func (Adapter) InstallHint() string {
	return "Moteur intégré à secscanner. Aucun binaire externe."
}
func (Adapter) Args(_, _ string, _ config.EngineConfig) ([]string, error) {
	return nil, nil
}
func (Adapter) Parse(string, []byte, int) ([]model.Finding, error) { return nil, nil }

// Scan walks target. Symlinks are not followed. Dotenv and private-key
// filenames are reported without opening those files.
func (Adapter) Scan(target string, limit int) ([]model.Finding, []byte, error) {
	if limit <= 0 {
		limit = 10000
	}
	var found []model.Finding
	seen := 0
	err := filepath.WalkDir(target, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, relErr := filepath.Rel(target, path)
		if relErr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		depth := strings.Count(rel, "/")
		if d.IsDir() {
			base := d.Name()
			if path != target && (skipDir(base) || depth > maxDepth) {
				return filepath.SkipDir
			}
			return nil
		}
		seen++
		if seen > maxFiles || len(found) >= limit {
			return filepath.SkipAll
		}
		name := d.Name()
		switch {
		case isDotEnv(name):
			found = append(found, findingOf("committed-dotenv", "secret", model.SeverityHigh, rel,
				"Fichier d'environnement versionné",
				"Le nom correspond à un fichier d'environnement. Son contenu n'est pas lu."))
		case isPrivateKeyName(name):
			found = append(found, findingOf("private-key-filename", "secret", model.SeverityHigh, rel,
				"Nom de clé privée",
				"Le nom correspond à une clé privée. Le fichier n'est pas lu."))
		case isDockerfile(name):
			if f, ok := dockerfileUser(path, rel); ok {
				found = append(found, f)
			}
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	raw, err := json.Marshal(found)
	if err != nil {
		return nil, nil, err
	}
	return found, raw, nil
}

func findingOf(rule, category string, sev model.Severity, rel, title, description string) model.Finding {
	return model.Finding{
		EngineName:      "inventory",
		RuleID:          rule,
		Category:        category,
		Severity:        sev,
		SeverityQuality: model.QualityMapped,
		Title:           title,
		Description:     description,
		FilePath:        rel,
		Fingerprint:     finding.Hash("inventory", rule, rel),
		Matchable:       true,
	}
}

func skipDir(name string) bool {
	switch name {
	case ".git", "node_modules", "vendor", ".venv", "venv", "dist", "build", "target", ".terraform":
		return true
	default:
		return false
	}
}

func isDotEnv(name string) bool {
	switch name {
	case ".env", ".env.local", ".env.production", ".env.development", ".env.test":
		return true
	default:
		return false
	}
}

func isPrivateKeyName(name string) bool {
	switch name {
	case "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519":
		return true
	default:
		return false
	}
}

func isDockerfile(name string) bool {
	return name == "Dockerfile" || strings.HasPrefix(name, "Dockerfile.")
}

func dockerfileUser(path, rel string) (model.Finding, bool) {
	f, err := os.Open(path)
	if err != nil {
		return model.Finding{}, false
	}
	defer f.Close()
	sc := bufio.NewScanner(io.LimitReader(f, 256*1024))
	user := ""
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "USER") {
			user = fields[1]
		}
	}
	if user == "" {
		return findingOf("dockerfile-no-user", "configuration", model.SeverityMedium, rel,
			"Dockerfile sans instruction USER",
			"Aucune instruction USER n'a été trouvée. Le contenu du fichier n'est pas conservé."), true
	}
	if user == "root" || user == "0" {
		return findingOf("dockerfile-user-root", "configuration", model.SeverityMedium, rel,
			"Dockerfile avec USER root",
			"La dernière instruction USER est root. Le contenu du fichier n'est pas conservé."), true
	}
	return model.Finding{}, false
}
