package finding

import (
	"testing"

	"github.com/alexandrebouttierdev/secscanner/internal/model"
)

func TestUnknownIsNotInfo(t *testing.T) {
	cases := []Mapped{
		MapTrivy("UNKNOWN"),
		MapTrivy(""),
		MapCheckov(""),
		MapSemgrep("", ""),
		MapGitleaks(nil),
	}
	for _, m := range cases {
		if m.Quality != model.QualityUnknown {
			t.Fatalf("quality %+v", m)
		}
		if m.Severity == model.SeverityInfo {
			t.Fatal("missing severity must not become Info")
		}
	}
}

func TestSemgrepImpactWins(t *testing.T) {
	m := MapSemgrep("WARNING", "HIGH")
	if m.Severity != model.SeverityHigh {
		t.Fatalf("got %s", m.Severity)
	}
	if MapSemgrep("ERROR", "").Severity != model.SeverityHigh {
		t.Fatal("ERROR maps to High, not Critical")
	}
}
