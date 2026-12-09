// Package gitleaks adapts the gitleaks CLI (v8, dir mode).
package gitleaks

import (
	"encoding/json"
	"fmt"

	"github.com/alexandrebouttierdev/secscanner/internal/config"
	"github.com/alexandrebouttierdev/secscanner/internal/engine"
	"github.com/alexandrebouttierdev/secscanner/internal/finding"
	"github.com/alexandrebouttierdev/secscanner/internal/model"
	"github.com/alexandrebouttierdev/secscanner/internal/redact"
)

// Adapter scans the working tree. History scanning (gitleaks git) is out of
// the MVP scope: the scan target is the selected directory.
type Adapter struct{}

func (Adapter) Name() string          { return "gitleaks" }
func (Adapter) Domain() string        { return "secrets" }
func (Adapter) DefaultBinary() string { return "gitleaks" }
func (Adapter) VersionArgs() []string { return []string{"version"} }
func (Adapter) InstallHint() string {
	return "Installer Gitleaks localement : https://github.com/gitleaks/gitleaks#installing"
}

// Args builds `gitleaks dir`. --redact keeps secrets out of the tool's own
// logs. The report file is still sanitized before we store it, because
// --redact does not always cover every JSON field.
func (Adapter) Args(target, reportPath string, _ config.EngineConfig) ([]string, error) {
	if target == "" || reportPath == "" {
		return nil, fmt.Errorf("gitleaks: chemin manquant")
	}
	return []string{
		"dir",
		"--source", target,
		"--no-banner",
		"--redact",
		"--exit-code", "0",
		"--log-level", "error",
		"--report-format", "json",
		"--report-path", reportPath,
	}, nil
}

type row struct {
	Description string   `json:"Description"`
	StartLine   int      `json:"StartLine"`
	EndLine     int      `json:"EndLine"`
	Secret      string   `json:"Secret"`
	Match       string   `json:"Match"`
	File        string   `json:"File"`
	RuleID      string   `json:"RuleID"`
	Tags        []string `json:"Tags"`
}

// Parse converts a gitleaks JSON report. An empty file means no finding.
func (Adapter) Parse(target string, raw []byte, limit int) ([]model.Finding, error) {
	raw = trim(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var rows []row
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, fmt.Errorf("json gitleaks: %w", err)
	}
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	out := make([]model.Finding, 0, len(rows))
	for _, r := range rows {
		file := engine.Rel(target, r.File)
		material := finding.SecretMaterial(firstNonEmpty(r.Secret, r.Match))
		mapped := finding.MapGitleaks(r.Tags)
		f := model.Finding{
			EngineName:      "gitleaks",
			RuleID:          fallback(r.RuleID, "unknown-rule"),
			Category:        "secret",
			Severity:        mapped.Severity,
			SeverityQuality: mapped.Quality,
			Title:           fallback(r.RuleID, "secret"),
			Description:     redact.Text(r.Description),
			FilePath:        file,
			StartLine:       r.StartLine,
			EndLine:         r.EndLine,
			Metadata: map[string]any{
				"occurrences": engine.Occurrences(file, r.StartLine, r.EndLine),
			},
		}
		if material == "" {
			f.Matchable = false
		} else {
			f.Matchable = true
			f.Fingerprint = finding.Hash("gitleaks", "secret", f.RuleID, file, material)
		}
		out = append(out, f)
	}
	return engine.Dedup(out), nil
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if v != "" && v != "[REDACTED]" {
			return v
		}
	}
	return ""
}

func fallback(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func trim(b []byte) []byte {
	i := 0
	j := len(b)
	for i < j && (b[i] == ' ' || b[i] == '\n' || b[i] == '\r' || b[i] == '\t') {
		i++
	}
	for j > i && (b[j-1] == ' ' || b[j-1] == '\n' || b[j-1] == '\r' || b[j-1] == '\t') {
		j--
	}
	return b[i:j]
}
