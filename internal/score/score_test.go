package score

import (
	"testing"

	"github.com/alexandrebouttierdev/secscanner/internal/model"
)

func TestWeightsAndFloor(t *testing.T) {
	one := Compute(map[model.Severity]int{model.SeverityCritical: 1})
	if one.Value != 75 {
		t.Fatalf("critical: %d", one.Value)
	}
	info := Compute(map[model.Severity]int{model.SeverityInfo: 4})
	if info.Value != 100 {
		t.Fatalf("info must not change the score: %d", info.Value)
	}
	unknown := Compute(map[model.Severity]int{model.SeverityUnknown: 1})
	if unknown.Value != 98 {
		t.Fatalf("unknown: %d", unknown.Value)
	}
	flood := Compute(map[model.Severity]int{model.SeverityCritical: 10})
	if flood.Value != 0 {
		t.Fatalf("floor: %d", flood.Value)
	}
}

func TestOpenVulnsIgnoreAccepted(t *testing.T) {
	b := FromOpenVulnerabilities([]model.Vulnerability{
		{Status: model.VulnOpen, Severity: model.SeverityHigh},
		{Status: model.VulnAcceptedRisk, Severity: model.SeverityCritical},
		{Status: model.VulnResolved, Severity: model.SeverityCritical},
	})
	if b.Value != 90 || b.High != 1 || b.Critical != 0 {
		t.Fatalf("%+v", b)
	}
}
