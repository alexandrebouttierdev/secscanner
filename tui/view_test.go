package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/alexandrebouttierdev/secscanner/internal/app"
	"github.com/alexandrebouttierdev/secscanner/internal/model"
	"github.com/alexandrebouttierdev/secscanner/internal/storage/sqlite"
)

func TestDashboardViewMentionsEmptyState(t *testing.T) {
	m := newModel(&app.Service{})
	m.width = 100
	m.height = 40
	m.screen = screenDash
	out := m.View()
	if !strings.Contains(out, "Tableau de bord") {
		t.Fatal(out)
	}
	if !strings.Contains(out, "Aucun scan") {
		t.Fatal(out)
	}
	m.screen = screenSettings
	m.draft = m.svc.Config()
	settings := m.View()
	if !strings.Contains(settings, "Repli secrets") {
		t.Fatal(settings)
	}
}

func TestDashboardUsesFrenchStatus(t *testing.T) {
	m := newModel(&app.Service{})
	m.width = 100
	m.height = 40
	m.dash = app.Dashboard{
		Scans:         2,
		Score:         80,
		Policy:        "incomplete",
		PolicyReasons: []string{"sévérités inconnues ouvertes : 1, la conformité reste incomplète"},
		Severities:    map[string]int{"High": 1, "Medium": 2, "unknown": 1},
		VulnByStatus:  map[string]int{"Open": 4, "Accepted Risk": 1},
		Engines: []model.EngineInfo{{
			Name:         "gitleaks",
			Availability: model.AvailabilityAvailable,
			Version:      "8.30.1",
		}},
		Recent: []sqlite.ScanListItem{{
			ProjectName: "exemple",
			Scan: model.Scan{
				ID:        "scan0002",
				Status:    model.RunCompletedWithWarnings,
				CreatedAt: time.Date(2026, 12, 9, 8, 40, 0, 0, time.UTC),
			},
		}},
	}
	out := m.View()
	for _, want := range []string{"Tableau de bord", "Score 80", "incomplète", "terminé avec avertissements", "disponible", "ouvert 4", "risque accepté 1"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q", want)
		}
	}
	if strings.Contains(out, "completed_with_warnings") || strings.Contains(out, "Accepted Risk") {
		t.Fatal("raw English status is still on the dashboard")
	}
}
