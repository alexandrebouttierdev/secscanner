package tui

import "github.com/charmbracelet/lipgloss"

var (
	titleStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("111"))
	mutedStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("245"))
	okStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("42"))
	warnStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("214"))
	errStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("203"))
	selStyle   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("230")).Background(lipgloss.Color("62"))
	boxStyle   = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("62")).Padding(0, 1)
)

func severityStyle(sev string) lipgloss.Style {
	switch sev {
	case "Critical":
		return lipgloss.NewStyle().Foreground(lipgloss.Color("196")).Bold(true)
	case "High":
		return lipgloss.NewStyle().Foreground(lipgloss.Color("203"))
	case "Medium":
		return lipgloss.NewStyle().Foreground(lipgloss.Color("214"))
	case "Low":
		return lipgloss.NewStyle().Foreground(lipgloss.Color("75"))
	case "Info":
		return lipgloss.NewStyle().Foreground(lipgloss.Color("245"))
	default:
		return mutedStyle
	}
}
