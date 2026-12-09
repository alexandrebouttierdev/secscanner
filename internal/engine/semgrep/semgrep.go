// Package semgrep adapts `semgrep scan` JSON output.
package semgrep

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/alexandrebouttierdev/secscanner/internal/config"
	"github.com/alexandrebouttierdev/secscanner/internal/engine"
	"github.com/alexandrebouttierdev/secscanner/internal/finding"
	"github.com/alexandrebouttierdev/secscanner/internal/model"
	"github.com/alexandrebouttierdev/secscanner/internal/redact"
)

// Adapter runs a local scan. Rules come from the configuration
// (default "auto", which may download registry rules — Semgrep's behaviour).
// Code excerpts in `extra.lines` are never copied onto findings.
type Adapter struct{}

func (Adapter) Name() string          { return "semgrep" }
func (Adapter) Domain() string        { return "analyse statique" }
func (Adapter) DefaultBinary() string { return "semgrep" }
func (Adapter) VersionArgs() []string { return []string{"--version"} }
func (Adapter) InstallHint() string {
	return "Installer Semgrep localement : https://semgrep.dev/docs/getting-started/"
}

// Args uses --metrics=off. --json-output writes the report we parse.
// --error is not set: findings are results, not a process failure.
func (Adapter) Args(target, reportPath string, cfg config.EngineConfig) ([]string, error) {
	rules := cfg.Rules
	if rules == "" {
		rules = "auto"
	}
	if strings.HasPrefix(rules, "-") {
		return nil, fmt.Errorf("semgrep: config refusée")
	}
	return []string{
		"scan",
		"--metrics=off",
		"--quiet",
		"--json",
		"--json-output=" + reportPath,
		"--config", rules,
		target,
	}, nil
}

type document struct {
	Results []result `json:"results"`
}

type result struct {
	CheckID string `json:"check_id"`
	Path    string `json:"path"`
	Start   pos    `json:"start"`
	End     pos    `json:"end"`
	Extra   extra  `json:"extra"`
}

type pos struct {
	Line int `json:"line"`
}

type extra struct {
	Message  string         `json:"message"`
	Severity string         `json:"severity"`
	Metadata map[string]any `json:"metadata"`
}

// Parse groups matches of the same rule in the same file. Line numbers are
// occurrences, not part of the fingerprint.
func (Adapter) Parse(target string, raw []byte, limit int) ([]model.Finding, error) {
	raw = trim(raw)
	if len(raw) == 0 {
		return nil, nil
	}
	var doc document
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("json semgrep: %w", err)
	}
	out := make([]model.Finding, 0, len(doc.Results))
	for _, r := range doc.Results {
		file := engine.Rel(target, r.Path)
		impact := metaString(r.Extra.Metadata, "impact")
		mapped := finding.MapSemgrep(r.Extra.Severity, impact)
		check := r.CheckID
		if check == "" {
			check = "unknown-check"
		}
		f := model.Finding{
			EngineName:      "semgrep",
			RuleID:          check,
			Category:        "sast",
			Severity:        mapped.Severity,
			SeverityQuality: mapped.Quality,
			Title:           check,
			Description:     clip(redact.Text(r.Extra.Message)),
			FilePath:        file,
			StartLine:       r.Start.Line,
			EndLine:         r.End.Line,
			Matchable:       true,
			Fingerprint:     finding.Hash("semgrep", "sast", check, file),
			References:      metaRefs(r.Extra.Metadata),
			Metadata: map[string]any{
				"cli_severity": r.Extra.Severity,
				"occurrences":  engine.Occurrences(file, r.Start.Line, r.End.Line),
			},
		}
		out = append(out, f)
	}
	out = engine.Dedup(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func metaString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	switch v := m[key].(type) {
	case string:
		return v
	default:
		return ""
	}
}

func metaRefs(m map[string]any) []model.Reference {
	if m == nil {
		return nil
	}
	var out []model.Reference
	for _, cwe := range asStrings(m["cwe"]) {
		out = append(out, model.Reference{Type: "cwe", ID: cwe})
	}
	for _, o := range asStrings(m["owasp"]) {
		out = append(out, model.Reference{Type: "owasp", ID: o})
	}
	return out
}

func asStrings(v any) []string {
	switch t := v.(type) {
	case string:
		if t == "" {
			return nil
		}
		return []string{t}
	case []any:
		var out []string
		for _, item := range t {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func clip(s string) string {
	if len(s) > 2000 {
		return s[:2000]
	}
	return s
}

func trim(b []byte) []byte {
	i, j := 0, len(b)
	for i < j && (b[i] == ' ' || b[i] == '\n' || b[i] == '\r' || b[i] == '\t') {
		i++
	}
	for j > i && (b[j-1] == ' ' || b[j-1] == '\n' || b[j-1] == '\r' || b[j-1] == '\t') {
		j--
	}
	return b[i:j]
}
