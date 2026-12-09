package comparison

import (
	"testing"

	"github.com/alexandrebouttierdev/secscanner/internal/model"
)

func finding(id, fp string, sev model.Severity) model.Finding {
	return model.Finding{
		ID: id, Fingerprint: fp, Matchable: true,
		Severity: sev, SeverityQuality: model.QualityMapped,
		Title: "t", RuleID: "r", FilePath: "a.go", EngineName: "semgrep",
	}
}

func TestStrictFingerprintAndNotObserved(t *testing.T) {
	out := CompareEngine(EngineInput{
		Name:            "semgrep",
		CurrentStatus:   model.RunCompleted,
		CurrentReliable: true,
		CurrentVersion:  "1.2.0",
		BaselineFound:   true,
		BaselineVersion: "1.2.0",
		SamePath:        true,
		SameBranch:      true,
		Baseline:        []model.Finding{finding("b1", "fp-stay", model.SeverityLow), finding("b2", "fp-gone", model.SeverityHigh)},
		Current:         []model.Finding{finding("c1", "fp-stay", model.SeverityHigh), finding("c2", "fp-new", model.SeverityMedium)},
	})
	if out.Comparability != model.ComparabilityComparable {
		t.Fatal(out.Comparability)
	}
	got := map[string]model.ComparisonItem{}
	for _, it := range out.Items {
		got[it.Fingerprint] = it
	}
	if got["fp-stay"].Presence != model.PresencePersisting {
		t.Fatal("stay")
	}
	flags := map[string]bool{}
	for _, f := range got["fp-stay"].ChangeFlags {
		flags[f] = true
	}
	if !flags[model.ChangeSeverityIncreased] {
		t.Fatalf("flags %+v", got["fp-stay"].ChangeFlags)
	}
	if got["fp-gone"].Presence != model.PresenceNotObserved {
		t.Fatal("absence is not_observed, never an automatic resolution")
	}
	if got["fp-new"].Presence != model.PresenceNew {
		t.Fatal("new")
	}
}

func TestFailedEngineProducesNoItems(t *testing.T) {
	out := CompareEngine(EngineInput{
		Name:            "trivy",
		CurrentStatus:   model.RunFailed,
		CurrentReliable: false,
		BaselineFound:   true,
		Baseline:        []model.Finding{finding("b", "fp", model.SeverityHigh)},
		Current:         nil,
	})
	if out.Comparability != model.ComparabilityNotComparable {
		t.Fatal(out.Comparability)
	}
	if len(out.Items) != 0 {
		t.Fatal("a failed engine must not emit not_observed")
	}
}

func TestReappearedAndVersionWarning(t *testing.T) {
	out := CompareEngine(EngineInput{
		Name:            "checkov",
		CurrentStatus:   model.RunCompleted,
		CurrentReliable: true,
		CurrentVersion:  "3.0.0",
		BaselineFound:   true,
		BaselineVersion: "2.0.0",
		SamePath:        true,
		SameBranch:      false,
		Current:         []model.Finding{finding("c", "fp", model.SeverityLow)},
		SeenEarlier:     map[string]bool{"fp": true},
	})
	if out.Comparability != model.ComparabilityWithWarnings {
		t.Fatal(out.Comparability)
	}
	if len(out.Warnings) < 2 {
		t.Fatalf("warnings %+v", out.Warnings)
	}
	if out.Items[0].Presence != model.PresenceReappeared {
		t.Fatal(out.Items[0].Presence)
	}
}

func TestUnmatchableIgnored(t *testing.T) {
	loose := finding("x", "", model.SeverityHigh)
	loose.Matchable = false
	loose.Fingerprint = ""
	out := CompareEngine(EngineInput{
		Name: "gitleaks", CurrentStatus: model.RunCompleted, CurrentReliable: true,
		BaselineFound: true, SamePath: true, SameBranch: true,
		Current:  []model.Finding{loose},
		Baseline: []model.Finding{loose},
	})
	if len(out.Items) != 0 {
		t.Fatal("unmatchable findings stay out of automatic matching")
	}
}

func TestOverall(t *testing.T) {
	if OverallStatus([]model.Comparability{model.ComparabilityComparable, model.ComparabilityNotComparable}) != model.ComparisonPartial {
		t.Fatal("partial")
	}
	if OverallStatus([]model.Comparability{model.ComparabilityNotComparable}) != model.ComparisonNotComparable {
		t.Fatal("not comparable is not a failure")
	}
}
