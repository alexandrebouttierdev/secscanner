package gitleaks

import (
	"strings"
	"testing"

	"github.com/alexandrebouttierdev/secscanner/internal/model"
)

func TestParseRedactsAndIgnoresLineInFingerprint(t *testing.T) {
	raw := []byte(`[
		{"Description":"Example key","StartLine":10,"EndLine":10,"Match":"AKIAIOSFODNN7EXAMPLE","Secret":"AKIAIOSFODNN7EXAMPLE","File":"config/app.env","RuleID":"aws-access-key","Tags":[]},
		{"Description":"Example key moved","StartLine":40,"EndLine":40,"Match":"AKIAIOSFODNN7EXAMPLE","Secret":"AKIAIOSFODNN7EXAMPLE","File":"config/app.env","RuleID":"aws-access-key","Tags":[]}
	]`)
	got, err := Adapter{}.Parse("/work/project", raw, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("same secret and rule should dedup, got %d", len(got))
	}
	f := got[0]
	if !f.Matchable || f.Fingerprint == "" {
		t.Fatal("expected a fingerprint")
	}
	if strings.Contains(f.Fingerprint, "AKIA") || strings.Contains(f.Description, "AKIA") {
		t.Fatalf("secret leaked: %+v", f)
	}
	if f.SeverityQuality != model.QualityUnknown {
		t.Fatal("gitleaks without a severity tag stays unknown, not Info")
	}
	if f.Severity == model.SeverityInfo {
		t.Fatal("must not invent Info")
	}
	occ, _ := f.Metadata["occurrences"].([]any)
	if len(occ) != 2 {
		t.Fatalf("occurrences %+v", f.Metadata)
	}
}

func TestParseEmpty(t *testing.T) {
	got, err := Adapter{}.Parse("/work", nil, 10)
	if err != nil || len(got) != 0 {
		t.Fatalf("%v %v", got, err)
	}
}
