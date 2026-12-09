package trivy

import (
	"strings"
	"testing"

	"github.com/alexandrebouttierdev/secscanner/internal/model"
)

func TestParseVulnMisconfigSecret(t *testing.T) {
	raw := []byte(`{
		"SchemaVersion": 2,
		"Results": [{
			"Target": "go.mod",
			"Vulnerabilities": [{
				"VulnerabilityID": "CVE-2024-0001",
				"PkgName": "example.com/lib",
				"InstalledVersion": "1.0.0",
				"FixedVersion": "1.2.0",
				"Severity": "HIGH",
				"Title": "Example overflow",
				"Description": "An example only.",
				"PrimaryURL": "https://example.test/CVE-2024-0001",
				"CweIDs": ["CWE-190"]
			}],
			"Misconfigurations": [{
				"ID": "DS002",
				"Title": "Image user",
				"Severity": "LOW",
				"Message": "Last user should not be root",
				"CauseMetadata": {"Resource": "Dockerfile", "StartLine": 3, "EndLine": 3}
			}],
			"Secrets": [{
				"RuleID": "aws-access-key-id",
				"Category": "AWS",
				"Severity": "CRITICAL",
				"Title": "AWS Access Key",
				"StartLine": 2,
				"EndLine": 2,
				"Match": "AKIAIOSFODNN7EXAMPLE"
			}]
		}]
	}`)
	got, err := Adapter{}.Parse("/work/app", raw, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d findings", len(got))
	}
	if got[0].Severity != model.SeverityHigh || !got[0].Matchable {
		t.Fatalf("vuln %+v", got[0])
	}
	if got[0].Fingerprint == "" || strings.Contains(got[0].Fingerprint, "1.0.0") {
		t.Fatal("package version must not be part of the fingerprint")
	}
	var secret model.Finding
	for _, f := range got {
		if f.Category == "secret" {
			secret = f
		}
	}
	if strings.Contains(secret.Description, "AKIA") || strings.Contains(secret.Title, "AKIA") {
		t.Fatal("secret value stored on the finding")
	}
	if !secret.Matchable {
		t.Fatal("secret with material should be matchable")
	}
}

func TestUnknownSeverity(t *testing.T) {
	raw := []byte(`{"Results":[{"Target":"go.mod","Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"p","Severity":"UNKNOWN","Title":"x"}]}]}`)
	got, err := Adapter{}.Parse("/work", raw, 10)
	if err != nil {
		t.Fatal(err)
	}
	if got[0].SeverityQuality != model.QualityUnknown || got[0].Severity == model.SeverityInfo {
		t.Fatalf("%+v", got[0])
	}
}
