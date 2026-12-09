// Package discovery identifies languages and manifests by reading file
// names. It never executes anything from the project.
package discovery

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/alexandrebouttierdev/secscanner/internal/model"
)

const (
	maxFiles = 20000
	maxDepth = 12
)

var skipDirs = map[string]struct{}{
	".git": {}, "node_modules": {}, "vendor": {}, ".venv": {}, "venv": {},
	"dist": {}, "build": {}, "target": {}, ".terraform": {},
}

// Inspect walks root and returns a summary. Symlinks that leave root are ignored.
func Inspect(root string) (model.Discovery, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return model.Discovery{}, err
	}
	var out model.Discovery
	langs := map[string]struct{}{}
	seenManifest := map[string]struct{}{}
	seenIaC := map[string]struct{}{}

	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil || strings.HasPrefix(rel, "..") {
			return nil
		}
		depth := 0
		if rel != "." {
			depth = strings.Count(rel, string(filepath.Separator)) + 1
		}
		name := d.Name()
		if d.IsDir() {
			if _, skip := skipDirs[name]; skip && path != root {
				return filepath.SkipDir
			}
			if depth > maxDepth {
				return filepath.SkipDir
			}
			if d.Type()&os.ModeSymlink != 0 && !inside(root, path) {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 && !inside(root, path) {
			return nil
		}
		out.FilesSeen++
		if out.FilesSeen > maxFiles {
			out.Truncated = true
			return fs.SkipAll
		}
		base := strings.ToLower(name)
		if lang, ok := languageOf(base); ok {
			langs[lang] = struct{}{}
		}
		if manifestOf(base) {
			seenManifest[rel] = struct{}{}
		}
		if iacOf(base) {
			seenIaC[rel] = struct{}{}
		}
		return nil
	})
	if err != nil {
		return model.Discovery{}, err
	}
	out.Languages = keys(langs)
	out.Manifests = keys(seenManifest)
	out.IaC = keys(seenIaC)
	return out, nil
}

func inside(root, path string) bool {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(root, resolved)
	if err != nil {
		return false
	}
	return rel == "." || !strings.HasPrefix(rel, "..")
}

func languageOf(base string) (string, bool) {
	switch base {
	case "go.mod", "go.sum":
		return "Go", true
	case "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml":
		return "Node.js", true
	case "requirements.txt", "pyproject.toml", "poetry.lock", "pipfile.lock":
		return "Python", true
	case "cargo.toml", "cargo.lock":
		return "Rust", true
	case "pom.xml":
		return "Java", true
	case "gemfile", "gemfile.lock":
		return "Ruby", true
	default:
		switch filepath.Ext(base) {
		case ".go":
			return "Go", true
		case ".py":
			return "Python", true
		case ".js", ".ts", ".tsx", ".jsx":
			return "Node.js", true
		case ".rs":
			return "Rust", true
		case ".java":
			return "Java", true
		case ".rb":
			return "Ruby", true
		}
	}
	return "", false
}

func manifestOf(base string) bool {
	switch base {
	case "go.mod", "package.json", "package-lock.json", "yarn.lock", "requirements.txt",
		"pyproject.toml", "poetry.lock", "pipfile.lock", "cargo.lock", "pom.xml", "gemfile.lock":
		return true
	default:
		return false
	}
}

func iacOf(base string) bool {
	switch filepath.Ext(base) {
	case ".tf", ".tfvars":
		return true
	}
	switch base {
	case "dockerfile", "chart.yaml":
		return true
	default:
		return strings.HasPrefix(base, "dockerfile")
	}
}

func keys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sortStrings(out)
	return out
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		j := i
		for j > 0 && s[j] < s[j-1] {
			s[j], s[j-1] = s[j-1], s[j]
			j--
		}
	}
}
