package tui

import (
	"strings"
	"testing"

	"github.com/alexandrebouttierdev/secscanner/internal/app"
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
