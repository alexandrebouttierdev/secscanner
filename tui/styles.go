package tui

import (
	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/lipgloss"
)

// Palette aligned with the site: warm near-black, muted type, green accent.
const (
	cBg       = "#0e0e0d"
	cSurface  = "#171714"
	cLine     = "#2a2a26"
	cFg       = "#eceae4"
	cMuted    = "#8d8b84"
	cAccent   = "#52c48d"
	cAccentBg = "#173028"
	cWarn     = "#e2b15a"
	cErr      = "#e36b6b"
	cCrit     = "#ff6b6b"
	cHigh     = "#e08a6a"
	cLow      = "#7eb6d6"
)

var (
	brandStyle   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(cFg)).Background(lipgloss.Color(cBg))
	pageTitle    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(cFg)).Background(lipgloss.Color(cBg))
	textStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color(cFg)).Background(lipgloss.Color(cBg))
	mutedStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color(cMuted)).Background(lipgloss.Color(cBg))
	okStyle      = lipgloss.NewStyle().Foreground(lipgloss.Color(cAccent)).Background(lipgloss.Color(cBg))
	warnStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color(cWarn)).Background(lipgloss.Color(cBg))
	errStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color(cErr)).Background(lipgloss.Color(cBg))
	accentStyle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(cAccent)).Background(lipgloss.Color(cBg))
	sectionStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(cMuted)).Background(lipgloss.Color(cBg))
	ruleStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color(cLine)).Background(lipgloss.Color(cBg))
	idleTab      = lipgloss.NewStyle().Foreground(lipgloss.Color(cMuted)).Background(lipgloss.Color(cBg))
	activeTab    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(cAccent)).Background(lipgloss.Color(cAccentBg))
	selStyle     = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(cFg)).Background(lipgloss.Color(cAccentBg))
	cardStyle    = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color(cLine)).
			BorderBackground(lipgloss.Color(cBg)).
			Background(lipgloss.Color(cSurface)).
			Foreground(lipgloss.Color(cFg)).
			Padding(0, 1).
			MarginRight(1).
			MarginBackground(lipgloss.Color(cBg))
	fieldText  = lipgloss.NewStyle().Foreground(lipgloss.Color(cFg)).Background(lipgloss.Color(cSurface))
	fieldMuted = lipgloss.NewStyle().Foreground(lipgloss.Color(cMuted)).Background(lipgloss.Color(cSurface))
)

func severityStyle(sev string) lipgloss.Style {
	switch sev {
	case "Critical":
		return lipgloss.NewStyle().Foreground(lipgloss.Color(cCrit)).Background(lipgloss.Color(cBg)).Bold(true)
	case "High":
		return lipgloss.NewStyle().Foreground(lipgloss.Color(cHigh)).Background(lipgloss.Color(cBg))
	case "Medium":
		return lipgloss.NewStyle().Foreground(lipgloss.Color(cWarn)).Background(lipgloss.Color(cBg))
	case "Low":
		return lipgloss.NewStyle().Foreground(lipgloss.Color(cLow)).Background(lipgloss.Color(cBg))
	case "Info":
		return mutedStyle
	default:
		return mutedStyle
	}
}

func styleControls(path, just *textinput.Model, sp *spinner.Model) {
	sp.Spinner = spinner.MiniDot
	sp.Style = lipgloss.NewStyle().Foreground(lipgloss.Color(cAccent))
	for _, in := range []*textinput.Model{path, just} {
		in.Prompt = ""
		in.PlaceholderStyle = fieldMuted
		in.TextStyle = fieldText
		in.Cursor.Style = lipgloss.NewStyle().Foreground(lipgloss.Color(cAccent)).Background(lipgloss.Color(cSurface))
	}
}
