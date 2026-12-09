// Package checkov adapts the Checkov CLI JSON output.
package checkov

import (
	"encoding/json"
	"fmt"

	"github.com/alexandrebouttierdev/secscanner/internal/config"
	"github.com/alexandrebouttierdev/secscanner/internal/engine"
	"github.com/alexandrebouttierdev/secscanner/internal/finding"
	"github.com/alexandrebouttierdev/secscanner/internal/model"
	"github.com/alexandrebouttierdev/secscanner/internal/redact"
)

// Adapter scans a directory. --compact drops code blocks from Checkov's
// own output. --download-external-modules false avoids fetching remote
// Terraform modules. --soft-fail keeps a non-zero exit code from meaning
// "the process crashed" when checks simply failed.
type Adapter struct{}

func (Adapter) Name() string          { return "checkov" }
func (Adapter) Domain() string        { return "infrastructure as code" }
func (Adapter) DefaultBinary() string { return "checkov" }
func (Adapter) VersionArgs() []string { return []string{"--version"} }
func (Adapter) InstallHint() string {
	return "Installer Checkov localement : https://www.checkov.io/2.Basics/Installing%20Checkov.html"
}

// Args writes JSON to reportPath. The path is a flag value, not a shell string.
func (Adapter) Args(target, reportPath string, _ config.EngineConfig) ([]string, error) {
	if target == "" || reportPath == "" {
		return nil, fmt.Errorf("checkov: chemin manquant")
	}
	return []string{
		"--directory", target,
		"--output", "json",
		"--output-file-path", reportPath,
		"--soft-fail",
		"--compact",
		"--quiet",
		"--download-external-modules", "false",
	}, nil
}

type report struct {
	CheckType string `json:"check_type"`
	Results   struct {
		FailedChecks []check `json:"failed_checks"`
	} `json:"results"`
}

type check struct {
	CheckID       string  `json:"check_id"`
	CheckName     string  `json:"check_name"`
	FilePath      string  `json:"file_path"`
	FileLineRange []int   `json:"file_line_range"`
	Resource      string  `json:"resource"`
	Guideline     string  `json:"guideline"`
	Severity      *string `json:"severity"`
}

// Parse accepts either one report object or a list of report objects.
func (Adapter) Parse(target string, raw []byte, limit int) ([]model.Finding, error) {
	raw = trim(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	reports, err := decode(raw)
	if err != nil {
		return nil, err
	}
	var out []model.Finding
	for _, rep := range reports {
		for _, c := range rep.Results.FailedChecks {
			file := engine.Rel(target, c.FilePath)
			start, end := 0, 0
			if len(c.FileLineRange) > 0 {
				start = c.FileLineRange[0]
			}
			if len(c.FileLineRange) > 1 {
				end = c.FileLineRange[1]
			}
			sev := ""
			if c.Severity != nil {
				sev = *c.Severity
			}
			mapped := finding.MapCheckov(sev)
			rule := c.CheckID
			if rule == "" {
				rule = "unknown-check"
			}
			f := model.Finding{
				EngineName:      "checkov",
				RuleID:          rule,
				Category:        "iac",
				Severity:        mapped.Severity,
				SeverityQuality: mapped.Quality,
				Title:           redact.Text(fallback(c.CheckName, rule)),
				Description:     redact.Text(fallback(c.CheckName, rule)),
				FilePath:        file,
				StartLine:       start,
				EndLine:         end,
				Matchable:       c.CheckID != "" && c.Resource != "",
				Metadata: map[string]any{
					"resource":    c.Resource,
					"check_type":  rep.CheckType,
					"occurrences": engine.Occurrences(file, start, end),
				},
			}
			if c.Guideline != "" {
				f.References = []model.Reference{{Type: "url", ID: c.Guideline}}
			}
			if f.Matchable {
				f.Fingerprint = finding.Hash("checkov", "iac", rule, file, c.Resource)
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

func decode(raw []byte) ([]report, error) {
	if len(raw) > 0 && raw[0] == '[' {
		var list []report
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, fmt.Errorf("json checkov: %w", err)
		}
		return list, nil
	}
	var one report
	if err := json.Unmarshal(raw, &one); err != nil {
		return nil, fmt.Errorf("json checkov: %w", err)
	}
	return []report{one}, nil
}

func fallback(s, def string) string {
	if s == "" {
		return def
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
