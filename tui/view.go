package tui

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/alexandrebouttierdev/secscanner/internal/model"
)

func (m Model) View() string {
	w := m.contentWidth()
	head := splitBody(m.header(w) + "\n" + m.rule(w) + "\n" + m.navBar())
	head = append(head, "")
	body := splitBody(m.screenBody())
	if m.errMsg != "" {
		body = append(body, "", errStyle.Render(m.errMsg))
	}
	if m.info != "" {
		body = append(body, "", okStyle.Render(m.info))
	}
	if m.svc != nil && m.svc.RestartPending() {
		body = append(body, "", warnStyle.Render("Une partie de la configuration attend un redémarrage."))
	}
	foot := []string{m.rule(w), m.footer(w)}
	padY := 0
	if m.width >= 60 {
		padY = 1
	}
	if m.height > 0 && m.width > 0 {
		limit := m.height - padY*2
		if limit < 8 {
			limit = m.height
			padY = 0
		}
		room := limit - len(head) - 1 - len(foot)
		if room < 1 {
			room = 1
		}
		if len(body) > room {
			body = append([]string{}, body[:room]...)
			body[len(body)-1] = mutedStyle.Render("…")
		}
		for len(head)+len(body)+1+len(foot) < limit {
			body = append(body, "")
		}
	}
	lines := append(append([]string{}, head...), body...)
	lines = append(lines, "")
	lines = append(lines, foot...)
	return m.paint(strings.Join(lines, "\n"), padY)
}

func splitBody(s string) []string {
	s = strings.TrimRight(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func (m Model) contentWidth() int {
	w := m.width
	if w <= 0 {
		return 88
	}
	if w >= 60 {
		return w - 4
	}
	if w < 20 {
		return 20
	}
	return w
}

func (m Model) header(w int) string {
	left := lipgloss.JoinHorizontal(lipgloss.Top,
		accentStyle.Render("●"),
		gap(2),
		brandStyle.Render("secscanner"),
	)
	right := mutedStyle.Render("local · " + model.AppVersion)
	g := w - lipgloss.Width(left) - lipgloss.Width(right)
	if g < 1 {
		return left
	}
	return lipgloss.JoinHorizontal(lipgloss.Top, left, gap(g), right)
}

func (m Model) navBar() string {
	w := m.contentWidth()
	if m.width == 0 || lipgloss.Width(m.tabRange(0, len(navItems), false)) <= w {
		return m.tabRange(0, len(navItems), false)
	}
	tight := m.tabRange(0, len(navItems), true)
	if lipgloss.Width(tight) <= w {
		return tight
	}
	return m.tabRange(0, 4, true) + "\n" + m.tabRange(4, len(navItems), true)
}

var navItems = []struct {
	key, label string
	scr        screen
}{
	{"d", "tableau", screenDash},
	{"e", "moteurs", screenEngines},
	{"n", "scan", screenNew},
	{"h", "historique", screenHistory},
	{"v", "vulnérabilités", screenVulns},
	{"p", "comparaisons", screenCompare},
	{"s", "réglages", screenSettings},
}

func (m Model) tabRange(from, to int, tight bool) string {
	if to > len(navItems) {
		to = len(navItems)
	}
	parts := make([]string, 0, (to-from)*2)
	for i := from; i < to; i++ {
		t := navItems[i]
		label := " " + t.key + "  " + t.label + " "
		if tight {
			label = t.key + " " + t.label
		}
		chip := idleTab.Render(label)
		if m.screen == t.scr {
			chip = activeTab.Render(label)
		}
		if len(parts) > 0 {
			parts = append(parts, gap(1))
		}
		parts = append(parts, chip)
	}
	if len(parts) == 0 {
		return ""
	}
	return lipgloss.JoinHorizontal(lipgloss.Top, parts...)
}

func (m Model) footer(w int) string {
	left := mutedStyle.Render(m.hint())
	right := mutedStyle.Render("r actualiser    q quitter")
	g := w - lipgloss.Width(left) - lipgloss.Width(right)
	if g < 2 {
		if m.hint() == "" {
			return right
		}
		return left + gap(3) + right
	}
	return lipgloss.JoinHorizontal(lipgloss.Top, left, gap(g), right)
}

func (m Model) hint() string {
	switch m.screen {
	case screenDash:
		return "n nouveau scan"
	case screenEngines:
		return "i installer    ↑↓ choisir"
	case screenNew:
		return "espace basculer    entrée lancer    tab zone"
	case screenProgress:
		if m.scanFinished {
			return "h historique"
		}
		return "x annuler"
	case screenFindings:
		return "1 JSON    2 SARIF    3 HTML"
	case screenHistory:
		return "entrée constats    b référence    c comparer"
	case screenCompare:
		if m.detail != nil {
			return "← liste"
		}
		return "entrée détail"
	case screenVulns:
		return "o ouvert    a risque accepté    f faux positif    u résolu"
	case screenSettings:
		return "← → modifier    entrée enregistrer"
	default:
		return ""
	}
}

func (m Model) rule(w int) string {
	if w < 1 {
		w = 1
	}
	return ruleStyle.Render(strings.Repeat("─", w))
}

func (m Model) paint(doc string, padY int) string {
	w := m.width
	if w <= 0 {
		return doc
	}
	padX := 2
	if w < 60 {
		padX = 0
	}
	inner := w - padX*2
	if inner < 1 {
		inner = w
		padX = 0
	}
	bg := lipgloss.NewStyle().Background(lipgloss.Color(cBg))
	side := ""
	if padX > 0 {
		side = bg.Render(strings.Repeat(" ", padX))
	}
	lines := strings.Split(doc, "\n")
	out := make([]string, 0, len(lines)+padY*2)
	blank := bg.Width(w).Render("")
	for i := 0; i < padY; i++ {
		out = append(out, blank)
	}
	for _, line := range lines {
		if lipgloss.Width(line) > inner {
			line = ansi.Truncate(line, inner, "")
		}
		extra := ""
		if room := inner - lipgloss.Width(line); room > 0 {
			extra = bg.Render(strings.Repeat(" ", room))
		}
		out = append(out, side+line+extra+side)
	}
	for i := 0; i < padY; i++ {
		out = append(out, blank)
	}
	return strings.Join(out, "\n")
}

func (m Model) screenBody() string {
	switch m.screen {
	case screenDash:
		return m.viewDash()
	case screenEngines:
		return m.viewEngines()
	case screenNew:
		return m.viewNew()
	case screenProgress:
		return m.viewProgress()
	case screenFindings:
		return m.viewFindings()
	case screenHistory:
		return m.viewHistory()
	case screenCompare:
		return m.viewCompare()
	case screenVulns:
		return m.viewVulns()
	case screenSettings:
		return m.viewSettings()
	default:
		return ""
	}
}

func (m Model) viewDash() string {
	var b strings.Builder
	b.WriteString(pageTitle.Render("Tableau de bord"))
	b.WriteString("\n")
	b.WriteString(mutedStyle.Render("scanner local DevSecOps"))
	b.WriteString("\n\n")
	b.WriteString(m.dashCards())
	b.WriteString("\n")
	for _, reason := range m.dash.PolicyReasons {
		b.WriteString(mutedStyle.Render(reason))
		b.WriteString("\n")
	}
	b.WriteString("\n")
	b.WriteString(section("Sévérités"))
	b.WriteString("\n")
	if len(m.dash.Severities) == 0 {
		b.WriteString(mutedStyle.Render("aucune observation"))
	} else {
		shown := false
		for _, sev := range []string{"Critical", "High", "Medium", "Low", "Info", "unknown"} {
			n, ok := m.dash.Severities[sev]
			if !ok || n == 0 {
				continue
			}
			label := sev
			if sev == "unknown" {
				label = "inconnue"
			}
			b.WriteString(sevChip(sev, fmt.Sprintf("%s %d", label, n)))
			shown = true
		}
		if !shown {
			b.WriteString(mutedStyle.Render("aucune observation"))
		}
	}
	b.WriteString("\n\n")
	b.WriteString(section("Vulnérabilités"))
	b.WriteString("\n")
	if len(m.dash.VulnByStatus) == 0 {
		b.WriteString(mutedStyle.Render("aucune"))
	} else {
		for i, item := range vulnChips(m.dash.VulnByStatus) {
			if i > 0 {
				b.WriteString(gap(1))
			}
			b.WriteString(statusChip(item))
		}
	}
	b.WriteString("\n\n")
	b.WriteString(section("Moteurs"))
	b.WriteString("\n")
	if len(m.dash.Engines) == 0 {
		b.WriteString(mutedStyle.Render("détection en cours…"))
		b.WriteString("\n")
	}
	for _, e := range m.dash.Engines {
		b.WriteString(engineRich(e, false))
		b.WriteString("\n")
	}
	b.WriteString("\n")
	b.WriteString(section("Scans récents"))
	b.WriteString("\n")
	if len(m.dash.Recent) == 0 {
		b.WriteString(mutedStyle.Render("Aucun scan. n pour en lancer un."))
		b.WriteString("\n")
		return b.String()
	}
	b.WriteString(scanHead())
	b.WriteString("\n")
	for _, sc := range m.dash.Recent {
		b.WriteString(m.row(-1, scanCells(sc.Scan, sc.ProjectName, "", false)))
		b.WriteString("\n")
	}
	return b.String()
}

func (m Model) dashCards() string {
	w := m.contentWidth()
	inner := 36
	stacked := w < 96
	if !stacked {
		inner = (w-2)/3 - 4
		if inner < 26 {
			stacked = true
			inner = 36
		}
	}
	if stacked && w-4 < inner {
		inner = max(18, w-4)
	}
	textW := inner - 2
	if textW < 8 {
		textW = 8
	}
	score, scoreSt := "en cours…", onSurface(mutedStyle)
	bar := ""
	if m.dash.Policy != "" {
		score = fmt.Sprintf("Score %d", m.dash.Score)
		scoreSt = onSurface(accentStyle)
		bar = scoreBar(m.dash.Score, m.dash.Policy, textW)
	}
	policy, policySt := policyValue(m.dash.Policy)
	cards := []string{
		cardBody("Résultat", scoreSt.Render(score), bar),
		cardBody("Conformité", onSurface(policySt).Render(policy), ""),
		cardBody("Scans", onSurface(pageTitle).Render(fmt.Sprintf("%d", m.dash.Scans)), onSurface(mutedStyle).Render(fmt.Sprintf("%d en attente · %d en cours", m.dash.PendingCompare, m.dash.RunningCompare))),
	}
	if stacked {
		parts := make([]string, len(cards))
		for i, body := range cards {
			parts[i] = cardStyle.MarginRight(0).MarginBottom(1).Width(inner).Render(body)
		}
		return lipgloss.JoinVertical(lipgloss.Left, parts...)
	}
	row := make([]string, len(cards))
	for i, body := range cards {
		style := cardStyle.Width(inner)
		if i == len(cards)-1 {
			style = style.MarginRight(0)
		}
		row[i] = style.Render(body)
	}
	return lipgloss.JoinHorizontal(lipgloss.Top, row...)
}

func cardBody(kicker, value, extra string) string {
	body := onSurface(sectionStyle).Render(strings.ToUpper(kicker)) + "\n" + value
	if extra != "" {
		body += "\n" + extra
	} else {
		body += "\n" + onSurface(mutedStyle).Render(" ")
	}
	return body
}

func scoreBar(score int, policy string, width int) string {
	if width < 4 {
		width = 4
	}
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	filled := score * width / 100
	if score > 0 && filled == 0 {
		filled = 1
	}
	on := onSurface(barTone(policy)).Render(strings.Repeat("━", filled))
	off := onSurface(mutedStyle).Render(strings.Repeat("━", width-filled))
	return on + off
}

func barTone(policy string) lipgloss.Style {
	switch policy {
	case "compliant":
		return okStyle
	case "non_compliant":
		return errStyle
	case "incomplete":
		return warnStyle
	default:
		return accentStyle
	}
}

func policyValue(status string) (string, lipgloss.Style) {
	switch status {
	case "compliant":
		return "conforme", okStyle
	case "non_compliant":
		return "non conforme", errStyle
	case "incomplete":
		return "incomplète", warnStyle
	case "":
		return "en cours…", mutedStyle
	default:
		return status, mutedStyle
	}
}

func sevChip(sev, text string) string {
	return severityStyle(sev).
		Background(lipgloss.Color(cSurface)).
		Padding(0, 1).
		MarginRight(1).
		MarginBackground(lipgloss.Color(cBg)).
		Render(text)
}

func statusChip(text string) string {
	return textStyle.
		Background(lipgloss.Color(cSurface)).
		Padding(0, 1).
		Render(text)
}

func vulnChips(counts map[string]int) []string {
	order := []string{"Open", "Accepted Risk", "False Positive", "Resolved"}
	seen := map[string]bool{}
	var out []string
	for _, key := range order {
		n := counts[key]
		if n == 0 {
			continue
		}
		out = append(out, fmt.Sprintf("%s %d", vulnLabel(key), n))
		seen[key] = true
	}
	var extra []string
	for key, n := range counts {
		if !seen[key] && n > 0 {
			extra = append(extra, key)
		}
	}
	sort.Strings(extra)
	for _, key := range extra {
		out = append(out, fmt.Sprintf("%s %d", key, counts[key]))
	}
	return out
}

func (m Model) viewEngines() string {
	var b strings.Builder
	b.WriteString(pageTitle.Render("Moteurs"))
	b.WriteString("\n")
	b.WriteString(mutedStyle.Render("Les moteurs manquants s'installent au démarrage. Un moteur absent ne bloque pas les autres."))
	b.WriteString("\n\n")
	if len(m.engines) == 0 {
		b.WriteString(mutedStyle.Render("Aucun résultat."))
		return b.String()
	}
	for i, e := range m.engines {
		word, tone := availWord(e.Availability)
		domainW := 44
		if budget := m.contentWidth() - 46; budget < domainW {
			domainW = max(12, budget)
		}
		cells := []cell{
			{"●", 3, tone},
			{e.Name, 12, textStyle},
			{clip(e.Domain, domainW), domainW, mutedStyle},
			{word, 18, tone},
		}
		if e.Version != "" {
			cells = append(cells, cell{e.Version, 0, mutedStyle})
		}
		b.WriteString(m.row(i, cells))
		b.WriteString("\n")
		if i == m.cursor {
			if e.InstallHint != "" {
				b.WriteString(mutedStyle.Render("    " + e.InstallHint))
				b.WriteString("\n")
			}
			if e.Message != "" && !strings.Contains(strings.ToLower(e.InstallHint), strings.ToLower(e.Message)) {
				b.WriteString(mutedStyle.Render("    " + e.Message))
				b.WriteString("\n")
			}
		}
	}
	return b.String()
}

func (m Model) viewNew() string {
	var b strings.Builder
	b.WriteString(pageTitle.Render("Nouveau scan"))
	b.WriteString("\n")
	b.WriteString(section("Répertoire"))
	b.WriteString("\n")
	border := lipgloss.Color(cLine)
	if m.focusPath {
		border = lipgloss.Color(cAccent)
	}
	field := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(border).
		BorderBackground(lipgloss.Color(cBg)).
		Background(lipgloss.Color(cSurface)).
		Padding(0, 1).
		Render(m.pathInput.View())
	b.WriteString(field)
	b.WriteString("\n\n")
	b.WriteString(section("Moteurs"))
	b.WriteString("\n")
	for i, name := range m.engineOrder {
		mark := "○"
		if m.chosen[name] {
			mark = "●"
		}
		hint := ""
		for _, e := range m.engines {
			if e.Name == name && e.Availability != model.AvailabilityAvailable {
				hint = "  " + availPlain(e.Availability)
			}
		}
		markStyle := mutedStyle
		if m.chosen[name] {
			markStyle = accentStyle
		}
		b.WriteString(m.row(i, []cell{{mark, 3, markStyle}, {name + hint, 0, textStyle}}))
		b.WriteString("\n")
	}
	b.WriteString("\n")
	b.WriteString(mutedStyle.Render("Tab change de zone. Le dépôt n'est pas exécuté."))
	return b.String()
}

func (m Model) viewProgress() string {
	var b strings.Builder
	title := pageTitle.Render("Progression")
	b.WriteString(title)
	if !m.scanFinished {
		b.WriteString(gap(2))
		b.WriteString(m.spinner.View())
	}
	b.WriteString("\n")
	b.WriteString(mutedStyle.Render(short(m.scanID)))
	b.WriteString("\n\n")
	if len(m.engineState) == 0 {
		b.WriteString(mutedStyle.Render("Préparation…"))
		b.WriteString("\n")
	}
	names := make([]string, 0, len(m.engineState))
	for name := range m.engineState {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		ev := m.engineState[name]
		label := statusLabel(model.RunStatus(ev.Status))
		line := lipgloss.JoinHorizontal(lipgloss.Top,
			textStyle.Width(12).Render(name),
			statusTone(model.RunStatus(ev.Status)).Width(28).Render(label),
			mutedStyle.Render(fmt.Sprintf("%d constats", ev.Findings)),
		)
		if ev.Message != "" {
			line += mutedStyle.Render("  " + clip(ev.Message, 60))
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	return b.String()
}

func (m Model) viewFindings() string {
	var b strings.Builder
	b.WriteString(pageTitle.Render("Constats"))
	b.WriteString(gap(2))
	b.WriteString(mutedStyle.Render(short(m.activeScan)))
	b.WriteString("\n\n")
	if len(m.findings) == 0 {
		b.WriteString(mutedStyle.Render("Aucun constat pour ce scan."))
		return b.String()
	}
	for i, f := range m.findings {
		sev := "inconnue"
		sevName := "unknown"
		if f.SeverityQuality == model.QualityMapped {
			sev = string(f.Severity)
			sevName = sev
		}
		titleMax := 40
		if budget := m.contentWidth() - 48; budget < titleMax {
			titleMax = max(8, budget)
		}
		b.WriteString(m.row(i, []cell{
			{f.EngineName, 12, textStyle},
			{sev, 12, severityStyle(sevName)},
			{clip(f.RuleID, 18), 20, mutedStyle},
			{clip(f.Title, titleMax), 0, textStyle},
		}))
		b.WriteString("\n")
		if i == m.cursor {
			where := f.FilePath
			if f.StartLine > 0 {
				where += fmt.Sprintf(":%d", f.StartLine)
			}
			if where != "" {
				b.WriteString(mutedStyle.Render("    " + where))
				b.WriteString("\n")
			}
			if !f.Matchable {
				b.WriteString(warnStyle.Render("    non comparable automatiquement"))
				b.WriteString("\n")
			}
		}
	}
	return b.String()
}

func (m Model) viewHistory() string {
	var b strings.Builder
	b.WriteString(pageTitle.Render("Historique"))
	b.WriteString("\n\n")
	if len(m.scans) == 0 {
		b.WriteString(mutedStyle.Render("Aucun scan."))
		return b.String()
	}
	b.WriteString(scanHead())
	b.WriteString("\n")
	for i, sc := range m.scans {
		partial := ""
		if sc.Scan.Partial {
			partial = " partiel"
		}
		b.WriteString(m.row(i, scanCells(sc.Scan, sc.ProjectName, partial, sc.Scan.ID == m.baselineID)))
		b.WriteString("\n")
	}
	return b.String()
}

func (m Model) viewCompare() string {
	var b strings.Builder
	b.WriteString(pageTitle.Render("Comparaisons"))
	b.WriteString("\n")
	b.WriteString(mutedStyle.Render("not_observed signifie absent de ce scan, pas corrigé."))
	b.WriteString("\n\n")
	if m.detail != nil {
		c := m.detail.Comparison
		b.WriteString(lipgloss.JoinHorizontal(lipgloss.Top,
			mutedStyle.Width(12).Render(short(c.ID)),
			textStyle.Width(14).Render(modeLabel(c.Mode)),
			statusTone(model.RunStatus(c.Status)).Render(cmpLabel(c.Status)),
		))
		b.WriteString("\n")
		b.WriteString(mutedStyle.Render("algo " + c.AlgorithmVersion))
		b.WriteString("\n\n")
		b.WriteString(countLine(c.CountNew, c.CountPersisting, c.CountNotObserved, c.CountReappeared))
		b.WriteString("\n")
		for _, w := range c.Warnings {
			b.WriteString(warnStyle.Render(w))
			b.WriteString("\n")
		}
		if len(m.detail.Engines) > 0 {
			b.WriteString("\n")
		}
		for _, e := range m.detail.Engines {
			b.WriteString(lipgloss.JoinHorizontal(lipgloss.Top,
				textStyle.Width(12).Render(e.EngineName),
				mutedStyle.Render(compLabel(e.Comparability)),
			))
			b.WriteString("\n")
		}
		b.WriteString("\n")
		if len(m.detail.Items) == 0 {
			b.WriteString(mutedStyle.Render("Aucun item comparable."))
			return b.String()
		}
		for i, it := range m.detail.Items {
			b.WriteString(m.row(i, []cell{
				{it.EngineName, 12, textStyle},
				{string(it.Presence), 16, presenceStyle(it.Presence)},
				{short(it.Fingerprint), 10, mutedStyle},
				{flagList(it.ChangeFlags), 0, mutedStyle},
			}))
			b.WriteString("\n")
		}
		return b.String()
	}
	if len(m.comparisons) == 0 {
		b.WriteString(mutedStyle.Render("Aucune comparaison. Elles sont créées après un scan terminé lorsqu'une référence fiable existe."))
		return b.String()
	}
	for i, c := range m.comparisons {
		b.WriteString(m.row(i, []cell{
			{short(c.ID), 10, mutedStyle},
			{modeLabel(c.Mode), 14, textStyle},
			{cmpLabel(c.Status), 16, statusTone(model.RunStatus(c.Status))},
			{fmt.Sprintf("+%d", c.CountNew), 6, okStyle},
			{fmt.Sprintf("=%d", c.CountPersisting), 6, textStyle},
			{fmt.Sprintf("-%d", c.CountNotObserved), 0, warnStyle},
		}))
		b.WriteString("\n")
	}
	return b.String()
}

func (m Model) viewVulns() string {
	var b strings.Builder
	b.WriteString(pageTitle.Render("Vulnérabilités"))
	b.WriteString("\n")
	b.WriteString(mutedStyle.Render("Une disparition ne passe jamais seule le statut à résolu."))
	b.WriteString("\n\n")
	if m.askingJust {
		b.WriteString(section("Justification"))
		b.WriteString("\n")
		b.WriteString(mutedStyle.Render(vulnLabel(string(m.nextStatus))))
		b.WriteString("\n")
		border := lipgloss.Color(cAccent)
		field := lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(border).
			BorderBackground(lipgloss.Color(cBg)).
			Background(lipgloss.Color(cSurface)).
			Padding(0, 1).
			Render(m.justify.View())
		b.WriteString(field)
		b.WriteString("\n\n")
	}
	if len(m.vulns) == 0 {
		b.WriteString(mutedStyle.Render("Aucune vulnérabilité suivie."))
		return b.String()
	}
	for i, v := range m.vulns {
		sev := "inconnue"
		sevName := "unknown"
		if v.Severity.IsBusiness() {
			sev = string(v.Severity)
			sevName = sev
		}
		b.WriteString(m.row(i, []cell{
			{vulnLabel(string(v.Status)), 18, textStyle},
			{v.EngineName, 12, textStyle},
			{sev, 12, severityStyle(sevName)},
			{clip(v.Title, 42), 0, textStyle},
		}))
		b.WriteString("\n")
	}
	if len(m.history) > 0 && m.cursor < len(m.vulns) {
		b.WriteString("\n")
		b.WriteString(section("Historique"))
		b.WriteString("\n")
		for _, h := range m.history {
			old := h.OldStatus
			if old == "" {
				old = "—"
			} else {
				old = vulnLabel(old)
			}
			b.WriteString(mutedStyle.Render(fmt.Sprintf("%s   %s → %s   %s   %s", fmtTime(h.CreatedAt), old, vulnLabel(string(h.NewStatus)), h.Actor, clip(h.Justification, 40))))
			b.WriteString("\n")
		}
	}
	return b.String()
}

func (m Model) viewSettings() string {
	var b strings.Builder
	b.WriteString(pageTitle.Render("Réglages"))
	b.WriteString("\n")
	if path := m.svc.Paths.ConfigFile; path != "" {
		b.WriteString(mutedStyle.Render(path))
		b.WriteString("\n")
	}
	b.WriteString(mutedStyle.Render("Le fichier invalide n'est jamais écrit."))
	b.WriteString("\n\n")
	rows := []struct{ label, value, note string }{
		{"Concurrence des moteurs", fmt.Sprintf("%d", m.draft.Scan.MaxConcurrency), "prochain scan"},
		{"Délai global", prettyDuration(m.draft.Scan.GlobalTimeout.Std()), "prochain scan"},
		{"Délai de grâce à l'annulation", prettyDuration(m.draft.Scan.GracePeriod.Std()), "prochain scan"},
		{"Trivy sans mise à jour de base", onOff(m.draft.Engines.Trivy.SkipDBUpdate), "prochain scan"},
		{"Repli secrets par environnement", onOff(m.draft.Secrets.AllowEnvFallback), "redémarrage"},
	}
	for i, row := range rows {
		b.WriteString(m.row(i, []cell{
			{row.label, 36, textStyle},
			{row.value, 8, accentStyle},
			{row.note, 0, mutedStyle},
		}))
		b.WriteString("\n")
	}
	b.WriteString("\n")
	b.WriteString(mutedStyle.Render("Semgrep rules"))
	b.WriteString(gap(2))
	b.WriteString(textStyle.Render(m.draft.Engines.Semgrep.Rules))
	b.WriteString("\n")
	workers := "automatique"
	if m.draft.Comparison.Workers > 0 {
		workers = fmt.Sprintf("%d", m.draft.Comparison.Workers)
	}
	b.WriteString(mutedStyle.Render("Tentatives de comparaison"))
	b.WriteString(gap(2))
	b.WriteString(textStyle.Render("3"))
	b.WriteString(gap(3))
	b.WriteString(mutedStyle.Render("workers"))
	b.WriteString(gap(2))
	b.WriteString(textStyle.Render(workers))
	return b.String()
}

type cell struct {
	text string
	w    int
	st   lipgloss.Style
}

func (m Model) row(i int, cells []cell) string {
	w := m.contentWidth()
	if w < 4 {
		w = 4
	}
	sel := i == m.cursor
	parts := make([]string, 0, len(cells)+3)
	used := 2
	if sel {
		parts = append(parts,
			lipgloss.NewStyle().Background(lipgloss.Color(cAccent)).Render(" "),
			selStyle.Width(1).Render(""),
		)
	} else {
		parts = append(parts, gap(2))
	}
	for _, c := range cells {
		st := c.st
		if sel {
			st = st.Background(lipgloss.Color(cAccentBg)).Bold(true)
		}
		if c.w > 0 {
			parts = append(parts, st.Width(c.w).Render(c.text))
			used += c.w
			continue
		}
		rendered := st.Render(c.text)
		parts = append(parts, rendered)
		used += lipgloss.Width(rendered)
	}
	if sel && used < w {
		parts = append(parts, selStyle.Width(w-used).Render(""))
	}
	return lipgloss.JoinHorizontal(lipgloss.Top, parts...)
}

func engineRich(e model.EngineInfo, withDomain bool) string {
	word, tone := availWord(e.Availability)
	parts := []string{
		tone.Render("●"),
		gap(2),
		textStyle.Width(12).Render(e.Name),
	}
	if withDomain {
		parts = append(parts, mutedStyle.Width(36).Render(clip(e.Domain, 34)))
	}
	parts = append(parts, tone.Width(20).Render(word))
	if e.Version != "" {
		parts = append(parts, mutedStyle.Render(e.Version))
	}
	return lipgloss.JoinHorizontal(lipgloss.Top, parts...)
}

func availWord(a model.Availability) (string, lipgloss.Style) {
	switch a {
	case model.AvailabilityAvailable:
		return "disponible", okStyle
	case model.AvailabilityUnavailable:
		return "absent", warnStyle
	case model.AvailabilityUnsupported:
		return "non pris en charge", warnStyle
	default:
		return "erreur", errStyle
	}
}

func availPlain(a model.Availability) string {
	word, _ := availWord(a)
	return word
}

func scanHead() string {
	return gap(2) + lipgloss.JoinHorizontal(lipgloss.Top,
		mutedStyle.Width(2).Render(""),
		mutedStyle.Width(10).Render("ID"),
		mutedStyle.Width(28).Render("STATUT"),
		mutedStyle.Width(18).Render("PROJET"),
		mutedStyle.Render("DATE"),
	)
}

func scanCells(sc model.Scan, project, partial string, baseline bool) []cell {
	mark, markStyle := " ", mutedStyle
	if baseline {
		mark, markStyle = "●", accentStyle
	}
	label := statusLabel(sc.Status)
	if partial != "" {
		label += partial
	}
	return []cell{
		{mark, 2, markStyle},
		{short(sc.ID), 10, mutedStyle},
		{label, 28, statusTone(sc.Status)},
		{clip(project, 16), 18, textStyle},
		{fmtTime(sc.CreatedAt), 0, mutedStyle},
	}
}

func statusLabel(s model.RunStatus) string {
	switch s {
	case model.RunPending:
		return "en attente"
	case model.RunRunning:
		return "en cours"
	case model.RunCompleted:
		return "terminé"
	case model.RunCompletedWithWarnings:
		return "terminé avec avertissements"
	case model.RunFailed:
		return "échec"
	case model.RunCancelled:
		return "annulé"
	case model.RunSkipped:
		return "ignoré"
	case model.RunUnavailable:
		return "indisponible"
	default:
		return string(s)
	}
}

func statusTone(s model.RunStatus) lipgloss.Style {
	switch s {
	case model.RunCompleted:
		return okStyle
	case model.RunCompletedWithWarnings, model.RunPending:
		return warnStyle
	case model.RunRunning:
		return accentStyle
	case model.RunFailed, model.RunCancelled:
		return errStyle
	default:
		return mutedStyle
	}
}

func vulnLabel(s string) string {
	switch model.VulnStatus(s) {
	case model.VulnOpen:
		return "ouvert"
	case model.VulnAcceptedRisk:
		return "risque accepté"
	case model.VulnFalsePositive:
		return "faux positif"
	case model.VulnResolved:
		return "résolu"
	default:
		return s
	}
}

func modeLabel(s model.ComparisonMode) string {
	switch s {
	case model.ComparisonAutomatic:
		return "automatique"
	case model.ComparisonManual:
		return "manuel"
	default:
		return string(s)
	}
}

func cmpLabel(s model.ComparisonStatus) string {
	switch s {
	case model.ComparisonPending:
		return "en attente"
	case model.ComparisonRunning:
		return "en cours"
	case model.ComparisonCompleted:
		return "terminée"
	case model.ComparisonPartial:
		return "partielle"
	case model.ComparisonFailed:
		return "échec"
	case model.ComparisonNotComparable:
		return "non comparable"
	default:
		return string(s)
	}
}

func compLabel(s model.Comparability) string {
	switch s {
	case model.ComparabilityComparable:
		return "comparable"
	case model.ComparabilityWithWarnings:
		return "comparable, avertissements"
	case model.ComparabilityNotComparable:
		return "non comparable"
	default:
		return string(s)
	}
}

func presenceStyle(p model.Presence) lipgloss.Style {
	switch p {
	case model.PresenceNew:
		return okStyle
	case model.PresenceNotObserved:
		return warnStyle
	case model.PresenceReappeared:
		return errStyle
	default:
		return textStyle
	}
}

func flagList(flags []string) string {
	if len(flags) == 0 {
		return ""
	}
	out := make([]string, len(flags))
	for i, f := range flags {
		switch f {
		case model.ChangeSeverityIncreased:
			out[i] = "sévérité en hausse"
		case model.ChangeSeverityDecreased:
			out[i] = "sévérité en baisse"
		case model.ChangeMetadataChanged:
			out[i] = "métadonnées"
		case model.ChangeUnchanged:
			out[i] = "inchangé"
		default:
			out[i] = f
		}
	}
	return strings.Join(out, ", ")
}

func countLine(newN, persisting, missing, back int) string {
	return lipgloss.JoinHorizontal(lipgloss.Top,
		okStyle.Render(fmt.Sprintf("nouveau %d", newN)),
		gap(3),
		textStyle.Render(fmt.Sprintf("persistant %d", persisting)),
		gap(3),
		warnStyle.Render(fmt.Sprintf("non observé %d", missing)),
		gap(3),
		errStyle.Render(fmt.Sprintf("réapparu %d", back)),
	)
}

func section(title string) string {
	return sectionStyle.Render(strings.ToUpper(title))
}

func onSurface(s lipgloss.Style) lipgloss.Style {
	return s.Background(lipgloss.Color(cSurface))
}

func gap(n int) string {
	if n < 1 {
		return ""
	}
	return lipgloss.NewStyle().Background(lipgloss.Color(cBg)).Render(strings.Repeat(" ", n))
}

func onOff(v bool) string {
	if v {
		return "oui"
	}
	return "non"
}

func prettyDuration(d time.Duration) string {
	if d <= 0 {
		return "0"
	}
	if d%time.Hour == 0 {
		n := d / time.Hour
		if n == 1 {
			return "1 h"
		}
		return fmt.Sprintf("%d h", n)
	}
	if d%time.Minute == 0 {
		return fmt.Sprintf("%d min", d/time.Minute)
	}
	if d%time.Second == 0 {
		return fmt.Sprintf("%d s", d/time.Second)
	}
	return d.String()
}
