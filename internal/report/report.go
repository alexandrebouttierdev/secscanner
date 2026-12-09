// Package report writes JSON, SARIF and HTML exports from normalized findings.
// Exports contain the stored finding, which has already been stripped of secrets.
package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"time"

	"github.com/alexandrebouttierdev/secscanner/internal/model"
	"github.com/alexandrebouttierdev/secscanner/internal/score"
)

// WriteJSON writes the findings document and returns its path.
func WriteJSON(dir, scanID string, findings []model.Finding) (string, error) {
	scored := score.FromFindings(findings)
	body, err := json.MarshalIndent(struct {
		ScanID   string          `json:"scan_id"`
		Exported string          `json:"exported_at"`
		Score    int             `json:"score"`
		Findings []model.Finding `json:"findings"`
	}{scanID, time.Now().UTC().Format(time.RFC3339), scored.Value, findings}, "", "  ")
	if err != nil {
		return "", err
	}
	return write(dir, scanID, "json", body)
}

// WriteSARIF writes a SARIF 2.1.0 document. Unknown severity becomes "none".
func WriteSARIF(dir, scanID string, findings []model.Finding) (string, error) {
	results := make([]map[string]any, 0, len(findings))
	rules := map[string]map[string]any{}
	for _, f := range findings {
		ruleID := f.EngineName + "/" + f.RuleID
		if _, ok := rules[ruleID]; !ok {
			rules[ruleID] = map[string]any{
				"id":               ruleID,
				"name":             f.Title,
				"shortDescription": map[string]string{"text": f.Title},
			}
		}
		result := map[string]any{
			"ruleId":  ruleID,
			"level":   sarifLevel(f),
			"message": map[string]string{"text": f.Description},
			"properties": map[string]any{
				"engine":          f.EngineName,
				"severity":        string(f.Severity),
				"severityQuality": string(f.SeverityQuality),
			},
		}
		if f.Fingerprint != "" {
			result["partialFingerprints"] = map[string]string{"secscanner/v1": f.Fingerprint}
		}
		if f.FilePath != "" {
			result["locations"] = []any{map[string]any{
				"physicalLocation": map[string]any{
					"artifactLocation": map[string]string{"uri": f.FilePath},
					"region":           map[string]int{"startLine": maxLine(f.StartLine)},
				},
			}}
		}
		results = append(results, result)
	}
	ruleList := make([]map[string]any, 0, len(rules))
	for _, r := range rules {
		ruleList = append(ruleList, r)
	}
	scored := score.FromFindings(findings)
	doc := map[string]any{
		"version": "2.1.0",
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"runs": []any{map[string]any{
			"tool": map[string]any{
				"driver": map[string]any{
					"name":    "secscanner",
					"version": model.AppVersion,
					"rules":   ruleList,
				},
			},
			"invocations": []any{map[string]any{
				"executionSuccessful": true,
				"properties":          map[string]any{"score": scored.Value},
			}},
			"properties": map[string]any{"score": scored.Value},
			"results":    results,
		}},
	}
	body, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	return write(dir, scanID, "sarif", body)
}

func sarifLevel(f model.Finding) string {
	if f.SeverityQuality != model.QualityMapped {
		return "none"
	}
	switch f.Severity {
	case model.SeverityCritical, model.SeverityHigh:
		return "error"
	case model.SeverityMedium:
		return "warning"
	case model.SeverityLow, model.SeverityInfo:
		return "note"
	default:
		return "none"
	}
}

func maxLine(n int) int {
	if n < 1 {
		return 1
	}
	return n
}

// WriteHTML writes a self-contained report. All text is escaped.
func WriteHTML(dir, scanID string, findings []model.Finding) (string, error) {
	tpl, err := template.New("report").Parse(htmlPage)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	scored := score.FromFindings(findings)
	data := struct {
		ScanID   string
		When     string
		Score    int
		Findings []model.Finding
	}{scanID, time.Now().UTC().Format(time.RFC3339), scored.Value, findings}
	if err := tpl.Execute(&buf, data); err != nil {
		return "", err
	}
	return write(dir, scanID, "html", buf.Bytes())
}

func write(dir, scanID, ext string, body []byte) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	name := fmt.Sprintf("%s.%s", scanID, ext)
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		return "", err
	}
	return path, nil
}

const htmlPage = `<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<title>secscanner {{.ScanID}}</title>
<style>
body { font-family: sans-serif; margin: 2rem; color: #1c1c1c; }
table { border-collapse: collapse; width: 100%; }
th, td { border-bottom: 1px solid #ddd; text-align: left; padding: 0.4rem; vertical-align: top; }
th { background: #f4f4f4; }
</style>
</head>
<body>
<h1>secscanner</h1>
<p>Scan {{.ScanID}} — export {{.When}}</p>
<p>Score de cet export : {{.Score}}. Critical retire 25, High 10, Medium 4, Low 1, une sévérité inconnue retire 2. Info ne change pas le score. Le plancher est 0. Ce chiffre n'est pas une certification.</p>
<table>
<tr><th>Moteur</th><th>Sévérité</th><th>Règle</th><th>Fichier</th><th>Titre</th></tr>
{{range .Findings}}
<tr>
<td>{{.EngineName}}</td>
<td>{{if eq .SeverityQuality "mapped"}}{{.Severity}}{{else}}inconnue{{end}}</td>
<td>{{.RuleID}}</td>
<td>{{.FilePath}}</td>
<td>{{.Title}}</td>
</tr>
{{else}}
<tr><td colspan="5">Aucun finding.</td></tr>
{{end}}
</table>
</body>
</html>
`
