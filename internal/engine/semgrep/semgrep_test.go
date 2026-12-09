package semgrep

import (
	"strings"
	"testing"

	"github.com/alexandrebouttierdev/secscanner/internal/model"
)

func TestParseGroupsByRuleAndFile(t *testing.T) {
	raw := []byte(`{
		"results": [
			{
				"check_id": "go.lang.security.audit.example",
				"path": "main.go",
				"start": {"line": 4},
				"end": {"line": 4},
				"extra": {
					"message": "Example finding",
					"severity": "WARNING",
					"metadata": {"impact": "HIGH", "cwe": ["CWE-79"], "owasp": "A03:2021"},
					"lines": "fmt.Println(AKIAIOSFODNN7EXAMPLE)"
				}
			},
			{
				"check_id": "go.lang.security.audit.example",
				"path": "main.go",
				"start": {"line": 20},
				"end": {"line": 21},
				"extra": {"message": "Example finding", "severity": "WARNING", "metadata": {"impact": "HIGH"}, "lines": "other"}
			}
		]
	}`)
	got, err := Adapter{}.Parse("/work/app", raw, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d", len(got))
	}
	f := got[0]
	if f.Severity != model.SeverityHigh {
		t.Fatalf("impact should win: %s", f.Severity)
	}
	if strings.Contains(f.Description, "AKIA") || strings.Contains(f.Title, "AKIA") {
		t.Fatal("snippet must not be stored on the finding")
	}
	occ := f.Metadata["occurrences"].([]any)
	if len(occ) != 2 {
		t.Fatalf("%+v", f.Metadata)
	}
	if len(f.References) < 2 {
		t.Fatalf("refs %+v", f.References)
	}
	moved := findingFingerprint(f)
	raw2 := strings.ReplaceAll(string(raw), `"line": 4`, `"line": 99`)
	got2, err := Adapter{}.Parse("/work/app", []byte(raw2), 50)
	if err != nil {
		t.Fatal(err)
	}
	if got2[0].Fingerprint != moved {
		t.Fatal("a moved line must keep the same fingerprint")
	}
}

func findingFingerprint(f model.Finding) string { return f.Fingerprint }
