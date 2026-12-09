package report

import (
	"os"
	"strings"
	"testing"

	"github.com/alexandrebouttierdev/secscanner/internal/model"
)

func TestExportsDoNotInventSeverity(t *testing.T) {
	dir := t.TempDir()
	findings := []model.Finding{{
		EngineName: "gitleaks", RuleID: "example", Category: "secret",
		Severity: model.SeverityUnknown, SeverityQuality: model.QualityUnknown,
		Title: "example", Description: "no secret here", FilePath: "a.env",
	}}
	path, err := WriteSARIF(dir, "scan-1", findings)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"level": "none"`) {
		t.Fatal(string(b))
	}
	htmlPath, err := WriteHTML(dir, "scan-1", findings)
	if err != nil {
		t.Fatal(err)
	}
	hb, _ := os.ReadFile(htmlPath)
	if !strings.Contains(string(hb), "inconnue") {
		t.Fatal(string(hb))
	}
}
