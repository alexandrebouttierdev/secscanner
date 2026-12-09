package engine

import (
	"path/filepath"
	"strings"

	"github.com/alexandrebouttierdev/secscanner/internal/model"
)

// Rel returns a project-relative slash path. Paths that escape the root
// are reduced to a base name so user home directories are not stored.
func Rel(root, path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	path = filepath.Clean(path)
	if filepath.IsAbs(path) {
		if rel, err := filepath.Rel(root, path); err == nil && rel != "." && !strings.HasPrefix(rel, "..") {
			return filepath.ToSlash(rel)
		}
		return filepath.ToSlash(filepath.Base(path))
	}
	if strings.HasPrefix(path, "..") {
		return filepath.ToSlash(filepath.Base(path))
	}
	return filepath.ToSlash(path)
}

// Dedup merges matchable findings that share a fingerprint and keeps every
// unmatchable finding distinct. Engines are never merged with each other;
// callers pass findings from a single engine.
func Dedup(in []model.Finding) []model.Finding {
	out := make([]model.Finding, 0, len(in))
	index := map[string]int{}
	for _, f := range in {
		if !f.Matchable || f.Fingerprint == "" {
			f.Matchable = false
			f.Fingerprint = ""
			out = append(out, f)
			continue
		}
		if i, ok := index[f.Fingerprint]; ok {
			prev := out[i].Metadata["occurrences"]
			extra := f.Metadata["occurrences"]
			out[i].Metadata["occurrences"] = appendAny(prev, extra)
			continue
		}
		if f.Metadata == nil {
			f.Metadata = map[string]any{}
		}
		index[f.Fingerprint] = len(out)
		out = append(out, f)
	}
	return out
}

func appendAny(prev, extra any) []any {
	var out []any
	if p, ok := prev.([]any); ok {
		out = append(out, p...)
	}
	if e, ok := extra.([]any); ok {
		out = append(out, e...)
	}
	return out
}

// Occurrences builds the metadata list for one location.
func Occurrences(file string, start, end int) []any {
	return []any{map[string]any{"file": file, "start_line": start, "end_line": end}}
}
