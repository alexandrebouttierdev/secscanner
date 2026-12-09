package policy

import (
	"testing"

	"github.com/alexandrebouttierdev/secscanner/internal/model"
)

func TestCeilings(t *testing.T) {
	limits := Limits{MaxOpenCritical: 0, MaxOpenHigh: 10}
	ok := Evaluate(nil, limits)
	if ok.Status != Compliant {
		t.Fatal(ok.Status)
	}
	bad := Evaluate([]model.Vulnerability{{Status: model.VulnOpen, Severity: model.SeverityCritical}}, limits)
	if bad.Status != NonCompliant {
		t.Fatal(bad.Status)
	}
	accepted := Evaluate([]model.Vulnerability{{Status: model.VulnAcceptedRisk, Severity: model.SeverityCritical}}, limits)
	if accepted.Status != Compliant {
		t.Fatal(accepted.Status)
	}
	unknown := Evaluate([]model.Vulnerability{{Status: model.VulnOpen, Severity: model.SeverityUnknown}}, limits)
	if unknown.Status != Incomplete {
		t.Fatal(unknown.Status)
	}
}
