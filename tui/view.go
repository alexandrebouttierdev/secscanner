package tui

import (
	"fmt"
	"strings"

	"github.com/alexandrebouttierdev/secscanner/internal/model"
)

func (m Model) View() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("secscanner"))
	b.WriteString(mutedStyle.Render("  scanner local DevSecOps"))
	b.WriteString("\n")
	b.WriteString(mutedStyle.Render("d tableau  e moteurs  n scan  h historique  v vulnérabilités  p comparaisons  s réglages  r actualiser  q quitter"))
	b.WriteString("\n\n")
	switch m.screen {
	case screenDash:
		b.WriteString(m.viewDash())
	case screenEngines:
		b.WriteString(m.viewEngines())
	case screenNew:
		b.WriteString(m.viewNew())
	case screenProgress:
		b.WriteString(m.viewProgress())
	case screenFindings:
		b.WriteString(m.viewFindings())
	case screenHistory:
		b.WriteString(m.viewHistory())
	case screenCompare:
		b.WriteString(m.viewCompare())
	case screenVulns:
		b.WriteString(m.viewVulns())
	case screenSettings:
		b.WriteString(m.viewSettings())
	}
	if m.errMsg != "" {
		b.WriteString("\n")
		b.WriteString(errStyle.Render(m.errMsg))
	}
	if m.info != "" {
		b.WriteString("\n")
		b.WriteString(okStyle.Render(m.info))
	}
	if m.svc.RestartPending() {
		b.WriteString("\n")
		b.WriteString(warnStyle.Render("Une partie de la configuration attend un redémarrage."))
	}
	return b.String()
}

func (m Model) viewDash() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("Tableau de bord"))
	b.WriteString("\n")
	b.WriteString(fmt.Sprintf("Scans %d\n", m.dash.Scans))
	if m.dash.Policy == "" {
		b.WriteString(mutedStyle.Render("Score en cours…"))
		b.WriteString("\n")
	} else {
		b.WriteString(fmt.Sprintf("Score %d\n", m.dash.Score))
		b.WriteString(policyLine(m.dash.Policy))
		b.WriteString("\n")
		for _, reason := range m.dash.PolicyReasons {
			b.WriteString(mutedStyle.Render(reason))
			b.WriteString("\n")
		}
	}
	b.WriteString("Sévérités : ")
	if len(m.dash.Severities) == 0 {
		b.WriteString(mutedStyle.Render("aucune observation"))
	}
	for _, sev := range []string{"Critical", "High", "Medium", "Low", "Info", "unknown"} {
		if n, ok := m.dash.Severities[sev]; ok && n > 0 {
			label := sev
			if sev == "unknown" {
				label = "inconnue"
			}
			b.WriteString(severityStyle(sev).Render(fmt.Sprintf(" %s %d", label, n)))
		}
	}
	b.WriteString("\nVulnérabilités : ")
	if len(m.dash.VulnByStatus) == 0 {
		b.WriteString(mutedStyle.Render("aucune"))
	}
	for status, n := range m.dash.VulnByStatus {
		b.WriteString(fmt.Sprintf(" %s %d", status, n))
	}
	b.WriteString(fmt.Sprintf("\nComparaisons en attente %d, en cours %d\n\n", m.dash.PendingCompare, m.dash.RunningCompare))
	b.WriteString("Moteurs\n")
	if len(m.dash.Engines) == 0 {
		b.WriteString(mutedStyle.Render("détection en cours…"))
		b.WriteString("\n")
	}
	for _, e := range m.dash.Engines {
		b.WriteString(fmt.Sprintf("  %-10s %s", e.Name, availability(e.Availability)))
		if e.Version != "" {
			b.WriteString("  " + e.Version)
		}
		b.WriteString("\n")
	}
	b.WriteString("\nScans récents\n")
	if len(m.dash.Recent) == 0 {
		b.WriteString(mutedStyle.Render("  Aucun scan. n pour en lancer un."))
		b.WriteString("\n")
	}
	for _, sc := range m.dash.Recent {
		b.WriteString(fmt.Sprintf("  %s  %-22s  %s  %s\n", short(sc.Scan.ID), sc.Scan.Status, sc.ProjectName, fmtTime(sc.Scan.CreatedAt)))
	}
	return b.String()
}

func policyLine(status string) string {
	switch status {
	case "compliant":
		return okStyle.Render("Conformité : conforme")
	case "non_compliant":
		return errStyle.Render("Conformité : non conforme")
	case "incomplete":
		return warnStyle.Render("Conformité : incomplète")
	default:
		return mutedStyle.Render("Conformité : " + status)
	}
}

func availability(a model.Availability) string {
	switch a {
	case model.AvailabilityAvailable:
		return okStyle.Render("disponible")
	case model.AvailabilityUnavailable:
		return warnStyle.Render("absent")
	case model.AvailabilityUnsupported:
		return warnStyle.Render("non pris en charge")
	default:
		return errStyle.Render("erreur")
	}
}

func (m Model) viewEngines() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("Moteurs"))
	b.WriteString("\n")
	b.WriteString(mutedStyle.Render("Les moteurs manquants s'installent au démarrage. i réinstalle le moteur sélectionné. Un moteur absent ne bloque pas les autres."))
	b.WriteString("\n\n")
	if len(m.engines) == 0 {
		b.WriteString(mutedStyle.Render("Aucun résultat."))
		return b.String()
	}
	for i, e := range m.engines {
		line := fmt.Sprintf("%-10s %-16s %s", e.Name, e.Domain, availability(e.Availability))
		if e.Version != "" {
			line += "  v" + e.Version
		}
		b.WriteString(m.line(i, line))
		b.WriteString("\n")
		if i == m.cursor {
			b.WriteString(mutedStyle.Render("  " + e.InstallHint))
			b.WriteString("\n")
			if e.Message != "" {
				b.WriteString(mutedStyle.Render("  " + e.Message))
				b.WriteString("\n")
			}
		}
	}
	return b.String()
}

func (m Model) viewNew() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("Nouveau scan"))
	b.WriteString("\n")
	b.WriteString("Répertoire\n")
	b.WriteString(m.pathInput.View())
	b.WriteString("\n\nMoteurs (espace pour basculer, entrée pour lancer)\n")
	for i, name := range m.engineOrder {
		mark := "[ ]"
		if m.chosen[name] {
			mark = "[x]"
		}
		hint := ""
		for _, e := range m.engines {
			if e.Name == name && e.Availability != model.AvailabilityAvailable {
				hint = " — " + string(e.Availability)
			}
		}
		b.WriteString(m.line(i, " "+mark+" "+name+hint))
		b.WriteString("\n")
	}
	b.WriteString(mutedStyle.Render("\nTab change de zone. Le dépôt n'est pas exécuté."))
	return b.String()
}

func (m Model) viewProgress() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("Progression"))
	b.WriteString(" ")
	if !m.scanFinished {
		b.WriteString(m.spinner.View())
	}
	b.WriteString("\n")
	b.WriteString(mutedStyle.Render(m.scanID))
	b.WriteString("\n\n")
	if len(m.engineState) == 0 {
		b.WriteString("Préparation…\n")
	}
	for name, ev := range m.engineState {
		b.WriteString(fmt.Sprintf("  %-10s %-22s %d findings", name, ev.Status, ev.Findings))
		if ev.Message != "" {
			b.WriteString("  " + clip(ev.Message, 60))
		}
		b.WriteString("\n")
	}
	if !m.scanFinished {
		b.WriteString(mutedStyle.Render("\nx annule le scan. Les moteurs déjà terminés gardent leurs résultats."))
	} else {
		b.WriteString(mutedStyle.Render("\nh pour l'historique, entrée sur un scan pour les findings."))
	}
	return b.String()
}

func (m Model) viewFindings() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("Findings"))
	b.WriteString(mutedStyle.Render("  " + short(m.activeScan)))
	b.WriteString("\n")
	b.WriteString(mutedStyle.Render("1 JSON   2 SARIF   3 HTML"))
	b.WriteString("\n\n")
	if len(m.findings) == 0 {
		b.WriteString(mutedStyle.Render("Aucune observation pour ce scan."))
		return b.String()
	}
	for i, f := range m.findings {
		sev := "inconnue"
		if f.SeverityQuality == model.QualityMapped {
			sev = string(f.Severity)
		}
		line := fmt.Sprintf("%-10s %-10s %-18s %s", f.EngineName, sev, clip(f.RuleID, 18), clip(f.Title, 40))
		b.WriteString(m.line(i, line))
		b.WriteString("\n")
		if i == m.cursor {
			b.WriteString(mutedStyle.Render("  " + f.FilePath))
			if f.StartLine > 0 {
				b.WriteString(mutedStyle.Render(fmt.Sprintf(":%d", f.StartLine)))
			}
			b.WriteString("\n")
			if !f.Matchable {
				b.WriteString(warnStyle.Render("  non comparable automatiquement"))
				b.WriteString("\n")
			}
		}
	}
	return b.String()
}

func (m Model) viewHistory() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("Historique"))
	b.WriteString("\n")
	b.WriteString(mutedStyle.Render("entrée findings   b fixe la référence   c compare le scan courant à la référence"))
	b.WriteString("\n\n")
	if len(m.scans) == 0 {
		b.WriteString(mutedStyle.Render("Aucun scan."))
		return b.String()
	}
	for i, sc := range m.scans {
		mark := " "
		if sc.Scan.ID == m.baselineID {
			mark = "*"
		}
		partial := ""
		if sc.Scan.Partial {
			partial = " partiel"
		}
		line := fmt.Sprintf("%s %s  %-22s  %-16s  %s%s", mark, short(sc.Scan.ID), sc.Scan.Status, clip(sc.ProjectName, 16), fmtTime(sc.Scan.CreatedAt), partial)
		b.WriteString(m.line(i, line))
		b.WriteString("\n")
	}
	return b.String()
}

func (m Model) viewCompare() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("Comparaisons"))
	b.WriteString("\n")
	b.WriteString(mutedStyle.Render("not_observed signifie absent de ce scan, pas corrigé. entrée ouvre le détail."))
	b.WriteString("\n\n")
	if m.detail != nil {
		c := m.detail.Comparison
		b.WriteString(fmt.Sprintf("%s  %s  %s  algo %s\n", short(c.ID), c.Mode, c.Status, c.AlgorithmVersion))
		b.WriteString(fmt.Sprintf("nouveau %d  persistant %d  non observé %d  réapparu %d\n", c.CountNew, c.CountPersisting, c.CountNotObserved, c.CountReappeared))
		for _, w := range c.Warnings {
			b.WriteString(warnStyle.Render("  " + w))
			b.WriteString("\n")
		}
		for _, e := range m.detail.Engines {
			b.WriteString(fmt.Sprintf("  %s  %s\n", e.EngineName, e.Comparability))
		}
		b.WriteString("\n")
		if len(m.detail.Items) == 0 {
			b.WriteString(mutedStyle.Render("Aucun item comparable."))
			return b.String()
		}
		for i, it := range m.detail.Items {
			flags := strings.Join(it.ChangeFlags, ",")
			line := fmt.Sprintf("%-12s %-14s %-8s %s", it.EngineName, it.Presence, short(it.Fingerprint), flags)
			b.WriteString(m.line(i, line))
			b.WriteString("\n")
		}
		b.WriteString(mutedStyle.Render("\ngauche pour revenir à la liste"))
		return b.String()
	}
	if len(m.comparisons) == 0 {
		b.WriteString(mutedStyle.Render("Aucune comparaison. Elles sont créées après un scan terminé lorsqu'une référence fiable existe."))
		return b.String()
	}
	for i, c := range m.comparisons {
		line := fmt.Sprintf("%s  %-12s %-18s  +%d =%d -%d", short(c.ID), c.Mode, c.Status, c.CountNew, c.CountPersisting, c.CountNotObserved)
		b.WriteString(m.line(i, line))
		b.WriteString("\n")
	}
	return b.String()
}

func (m Model) viewVulns() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("Vulnérabilités"))
	b.WriteString("\n")
	b.WriteString(mutedStyle.Render("o ouvert   a risque accepté   f faux positif   u résolu   entrée historique"))
	b.WriteString("\n")
	b.WriteString(mutedStyle.Render("Une disparition ne passe jamais seule le statut à résolu."))
	b.WriteString("\n\n")
	if m.askingJust {
		b.WriteString("Justification pour " + string(m.nextStatus) + "\n")
		b.WriteString(m.justify.View())
		b.WriteString("\n")
	}
	if len(m.vulns) == 0 {
		b.WriteString(mutedStyle.Render("Aucune vulnérabilité suivie."))
		return b.String()
	}
	for i, v := range m.vulns {
		sev := "inconnue"
		if v.Severity.IsBusiness() {
			sev = string(v.Severity)
		}
		line := fmt.Sprintf("%-16s %-10s %-8s %s", v.Status, v.EngineName, sev, clip(v.Title, 42))
		b.WriteString(m.line(i, line))
		b.WriteString("\n")
	}
	if len(m.history) > 0 && m.cursor < len(m.vulns) {
		b.WriteString("\nHistorique\n")
		for _, h := range m.history {
			old := h.OldStatus
			if old == "" {
				old = "—"
			}
			b.WriteString(fmt.Sprintf("  %s  %s → %s  %s  %s\n", fmtTime(h.CreatedAt), old, h.NewStatus, h.Actor, clip(h.Justification, 40)))
		}
	}
	return b.String()
}

func (m Model) viewSettings() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("Réglages"))
	b.WriteString("\n")
	b.WriteString(mutedStyle.Render("← → modifie, entrée enregistre. Le fichier invalide n'est jamais écrit."))
	b.WriteString("\n")
	b.WriteString(mutedStyle.Render(m.svc.Paths.ConfigFile))
	b.WriteString("\n\n")
	rows := []string{
		fmt.Sprintf("Concurrence des moteurs          %d     (prochain scan)", m.draft.Scan.MaxConcurrency),
		fmt.Sprintf("Délai global                     %s  (prochain scan)", m.draft.Scan.GlobalTimeout),
		fmt.Sprintf("Délai de grâce à l'annulation    %s  (prochain scan)", m.draft.Scan.GracePeriod),
		fmt.Sprintf("Trivy sans mise à jour de base   %t     (prochain scan)", m.draft.Engines.Trivy.SkipDBUpdate),
		fmt.Sprintf("Repli secrets par environnement %t     (redémarrage)", m.draft.Secrets.AllowEnvFallback),
	}
	for i, row := range rows {
		b.WriteString(m.line(i, row))
		b.WriteString("\n")
	}
	b.WriteString(mutedStyle.Render("\nSemgrep rules : " + m.draft.Engines.Semgrep.Rules))
	b.WriteString(mutedStyle.Render("\nTentatives de comparaison : 3 (décision fixe). Workers : "))
	workers := "automatique"
	if m.draft.Comparison.Workers > 0 {
		workers = fmt.Sprintf("%d", m.draft.Comparison.Workers)
	}
	b.WriteString(mutedStyle.Render(workers))
	return b.String()
}
