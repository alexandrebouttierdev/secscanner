// Package trivy adapts `trivy fs` JSON reports (schema version 2).
package trivy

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

// Adapter runs vulnerability, misconfiguration and secret scanners.
// Misconfiguration is off by default in `trivy fs`; it is requested explicitly.
type Adapter struct{}

func (Adapter) Name() string          { return "trivy" }
func (Adapter) Domain() string        { return "vulnérabilités, configurations, secrets" }
func (Adapter) DefaultBinary() string { return "trivy" }
func (Adapter) VersionArgs() []string { return []string{"--version"} }
func (Adapter) InstallHint() string {
	return "Installer Trivy localement : https://trivy.dev/docs/latest/getting-started/installation/"
}

// Args builds a filesystem scan. The database update stays on unless the
// user sets skip_db_update. Trivy may then contact the network; that is
// the tool's own behaviour, not an install performed by secscanner.
func (Adapter) Args(target, reportPath string, cfg config.EngineConfig) ([]string, error) {
	if target == "" || reportPath == "" {
		return nil, fmt.Errorf("trivy: chemin manquant")
	}
	args := []string{
		"fs",
		"--quiet",
		"--format", "json",
		"--output", reportPath,
		"--scanners", "vuln,misconfig,secret",
	}
	if cfg.SkipDBUpdate {
		args = append(args, "--skip-db-update", "--skip-java-db-update")
	}
	args = append(args, target)
	return args, nil
}

type report struct {
	Results []result `json:"Results"`
}

type result struct {
	Target            string    `json:"Target"`
	Vulnerabilities   []vuln    `json:"Vulnerabilities"`
	Misconfigurations []misconf `json:"Misconfigurations"`
	Secrets           []secret  `json:"Secrets"`
}

type vuln struct {
	VulnerabilityID  string   `json:"VulnerabilityID"`
	PkgName          string   `json:"PkgName"`
	InstalledVersion string   `json:"InstalledVersion"`
	FixedVersion     string   `json:"FixedVersion"`
	Severity         string   `json:"Severity"`
	Title            string   `json:"Title"`
	Description      string   `json:"Description"`
	PrimaryURL       string   `json:"PrimaryURL"`
	CweIDs           []string `json:"CweIDs"`
	References       []string `json:"References"`
}

type misconf struct {
	ID            string `json:"ID"`
	Title         string `json:"Title"`
	Description   string `json:"Description"`
	Severity      string `json:"Severity"`
	Message       string `json:"Message"`
	PrimaryURL    string `json:"PrimaryURL"`
	CauseMetadata struct {
		Resource  string `json:"Resource"`
		StartLine int    `json:"StartLine"`
		EndLine   int    `json:"EndLine"`
	} `json:"CauseMetadata"`
}

type secret struct {
	RuleID    string `json:"RuleID"`
	Category  string `json:"Category"`
	Severity  string `json:"Severity"`
	Title     string `json:"Title"`
	StartLine int    `json:"StartLine"`
	EndLine   int    `json:"EndLine"`
	Match     string `json:"Match"`
}

// Parse reads a Trivy JSON document.
func (Adapter) Parse(target string, raw []byte, limit int) ([]model.Finding, error) {
	raw = bytesTrim(raw)
	if len(raw) == 0 {
		return nil, nil
	}
	var doc report
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("json trivy: %w", err)
	}
	var out []model.Finding
	for _, res := range doc.Results {
		file := engine.Rel(target, res.Target)
		for _, v := range res.Vulnerabilities {
			mapped := finding.MapTrivy(v.Severity)
			f := model.Finding{
				EngineName:      "trivy",
				RuleID:          fallback(v.VulnerabilityID, "unknown-vuln"),
				Category:        "vulnerability",
				Severity:        mapped.Severity,
				SeverityQuality: mapped.Quality,
				Title:           redact.Text(fallback(v.Title, v.VulnerabilityID)),
				Description:     clip(redact.Text(v.Description)),
				FilePath:        file,
				Matchable:       v.VulnerabilityID != "" && v.PkgName != "",
				Metadata: map[string]any{
					"package":           v.PkgName,
					"installed_version": v.InstalledVersion,
					"fixed_version":     v.FixedVersion,
					"occurrences":       engine.Occurrences(file, 0, 0),
				},
			}
			f.References = refs(v.VulnerabilityID, v.CweIDs, v.PrimaryURL)
			if f.Matchable {
				// Version is metadata, not identity: an upgrade that keeps the
				// same CVE stays the same vulnerability until it disappears.
				f.Fingerprint = finding.Hash("trivy", "vuln", v.VulnerabilityID, v.PkgName, file)
			}
			out = append(out, f)
		}
		for _, m := range res.Misconfigurations {
			mapped := finding.MapTrivy(m.Severity)
			resource := m.CauseMetadata.Resource
			f := model.Finding{
				EngineName:      "trivy",
				RuleID:          fallback(m.ID, "unknown-misconfig"),
				Category:        "misconfig",
				Severity:        mapped.Severity,
				SeverityQuality: mapped.Quality,
				Title:           redact.Text(fallback(m.Title, m.ID)),
				Description:     clip(redact.Text(firstNonEmpty(m.Message, m.Description))),
				FilePath:        file,
				StartLine:       m.CauseMetadata.StartLine,
				EndLine:         m.CauseMetadata.EndLine,
				Matchable:       m.ID != "",
				Metadata: map[string]any{
					"resource":    resource,
					"occurrences": engine.Occurrences(file, m.CauseMetadata.StartLine, m.CauseMetadata.EndLine),
				},
			}
			if m.PrimaryURL != "" {
				f.References = []model.Reference{{Type: "url", ID: m.PrimaryURL}}
			}
			if f.Matchable {
				f.Fingerprint = finding.Hash("trivy", "misconfig", m.ID, file, resource)
			}
			out = append(out, f)
		}
		for _, s := range res.Secrets {
			mapped := finding.MapTrivy(s.Severity)
			material := finding.SecretMaterial(s.Match)
			f := model.Finding{
				EngineName:      "trivy",
				RuleID:          fallback(s.RuleID, s.Category),
				Category:        "secret",
				Severity:        mapped.Severity,
				SeverityQuality: mapped.Quality,
				Title:           redact.Text(fallback(s.Title, s.RuleID)),
				Description:     "Secret signalé par Trivy. La valeur n'est pas conservée.",
				FilePath:        file,
				StartLine:       s.StartLine,
				EndLine:         s.EndLine,
				Metadata: map[string]any{
					"occurrences": engine.Occurrences(file, s.StartLine, s.EndLine),
				},
			}
			if material == "" {
				f.Matchable = false
			} else {
				f.Matchable = true
				f.Fingerprint = finding.Hash("trivy", "secret", f.RuleID, file, material)
			}
			out = append(out, f)
		}
	}
	out = engine.Dedup(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func refs(cve string, cwes []string, primary string) []model.Reference {
	var out []model.Reference
	if strings.HasPrefix(cve, "CVE-") {
		out = append(out, model.Reference{Type: "cve", ID: cve})
	}
	for _, cwe := range cwes {
		if cwe != "" {
			out = append(out, model.Reference{Type: "cwe", ID: cwe})
		}
	}
	if primary != "" {
		out = append(out, model.Reference{Type: "url", ID: primary})
	}
	return out
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func fallback(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

func clip(s string) string {
	if len(s) > 2000 {
		return s[:2000]
	}
	return s
}

func bytesTrim(b []byte) []byte {
	i, j := 0, len(b)
	for i < j && (b[i] == ' ' || b[i] == '\n' || b[i] == '\r' || b[i] == '\t') {
		i++
	}
	for j > i && (b[j-1] == ' ' || b[j-1] == '\n' || b[j-1] == '\r' || b[j-1] == '\t') {
		j--
	}
	return b[i:j]
}
