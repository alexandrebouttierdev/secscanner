package tui

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/alexandrebouttierdev/secscanner/internal/app"
)

func TestScreensStayOnTheService(t *testing.T) {
	dir := t.TempDir()
	switch runtime.GOOS {
	case "windows":
		t.Setenv("AppData", dir)
	case "darwin":
		t.Setenv("HOME", filepath.Join(dir, "home"))
	default:
		t.Setenv("XDG_CONFIG_HOME", dir)
	}
	svc, err := app.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	m := newModel(svc)
	loaded := loadDash(svc)()
	next, _ := m.Update(loaded)
	m = next.(Model)
	if !strings.Contains(m.View(), "Score 100") || !strings.Contains(m.View(), "conforme") {
		t.Fatal(m.View())
	}
	for _, key := range []string{"e", "h", "v", "p", "s", "d"} {
		updated, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(key)})
		m = updated.(Model)
		if cmd != nil {
			again, _ := m.Update(cmd())
			m = again.(Model)
		}
	}
	if !strings.Contains(m.View(), "Tableau de bord") {
		t.Fatal(m.View())
	}
	engines, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("e")})
	m = engines.(Model)
	if cmd != nil {
		again, _ := m.Update(cmd())
		m = again.(Model)
	}
	hit, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("i")})
	m = hit.(Model)
	if !strings.Contains(m.View(), "intégré") && !strings.Contains(m.info, "intégré") {
		t.Fatalf("info %q view %s", m.info, m.View())
	}
}
