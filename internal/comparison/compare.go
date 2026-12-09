// Package comparison matches findings by strict fingerprint.
// A missing finding is not_observed. It is never treated as a fix.
package comparison

import (
	"github.com/alexandrebouttierdev/secscanner/internal/model"
)

// EngineInput is everything the matcher needs for one engine.
// Current and Baseline contain matchable findings only.
type EngineInput struct {
	Name            string
	CurrentStatus   model.RunStatus
	CurrentReliable bool
	CurrentVersion  string
	BaselineFound   bool
	BaselineVersion string
	SamePath        bool
	SameBranch      bool
	Current         []model.Finding
	Baseline        []model.Finding
	// SeenEarlier is true when the fingerprint existed in a reliable scan
	// older than the baseline. Used to distinguish new from reappeared.
	SeenEarlier map[string]bool
}

// EngineOutput is the verdict for one engine. Items are empty when the
// engine is not comparable, so a failure cannot produce not_observed.
type EngineOutput struct {
	Comparability model.Comparability
	Warnings      []string
	Items         []model.ComparisonItem
}

// CompareEngine applies the MVP rules.
func CompareEngine(in EngineInput) EngineOutput {
	out := EngineOutput{Comparability: model.ComparabilityNotComparable}
	if !in.CurrentReliable || in.CurrentStatus != model.RunCompleted {
		out.Warnings = append(out.Warnings, "résultat courant non fiable ("+string(in.CurrentStatus)+"): aucune conclusion")
		return out
	}
	if !in.BaselineFound {
		out.Warnings = append(out.Warnings, "aucune référence fiable pour ce moteur")
		return out
	}
	out.Comparability = model.ComparabilityComparable
	if in.CurrentVersion != "" && in.BaselineVersion != "" && in.CurrentVersion != in.BaselineVersion {
		out.Comparability = model.ComparabilityWithWarnings
		out.Warnings = append(out.Warnings, "version du moteur différente ("+in.BaselineVersion+" → "+in.CurrentVersion+")")
	}
	if !in.SamePath {
		out.Comparability = model.ComparabilityWithWarnings
		out.Warnings = append(out.Warnings, "chemin analysé différent")
	}
	if !in.SameBranch {
		out.Comparability = model.ComparabilityWithWarnings
		out.Warnings = append(out.Warnings, "branche git différente")
	}

	base := map[string]model.Finding{}
	for _, f := range in.Baseline {
		if f.Matchable && f.Fingerprint != "" {
			base[f.Fingerprint] = f
		}
	}
	cur := map[string]model.Finding{}
	for _, f := range in.Current {
		if f.Matchable && f.Fingerprint != "" {
			cur[f.Fingerprint] = f
		}
	}
	for fp, f := range cur {
		prev, ok := base[fp]
		item := model.ComparisonItem{
			EngineName:       in.Name,
			Fingerprint:      fp,
			CurrentFindingID: f.ID,
			CurrentSeverity:  sev(f),
		}
		if !ok {
			if in.SeenEarlier[fp] {
				item.Presence = model.PresenceReappeared
			} else {
				item.Presence = model.PresenceNew
			}
			out.Items = append(out.Items, item)
			continue
		}
		item.Presence = model.PresencePersisting
		item.PreviousFindingID = prev.ID
		item.PreviousSeverity = sev(prev)
		item.ChangeFlags = changeFlags(prev, f)
		out.Items = append(out.Items, item)
	}
	for fp, prev := range base {
		if _, ok := cur[fp]; ok {
			continue
		}
		out.Items = append(out.Items, model.ComparisonItem{
			EngineName:        in.Name,
			Fingerprint:       fp,
			PreviousFindingID: prev.ID,
			PreviousSeverity:  sev(prev),
			Presence:          model.PresenceNotObserved,
			ChangeFlags:       []string{model.ChangeUnchanged},
		})
	}
	return out
}

func sev(f model.Finding) string {
	if f.SeverityQuality == model.QualityMapped && f.Severity.IsBusiness() {
		return string(f.Severity)
	}
	return ""
}

func changeFlags(prev, cur model.Finding) []string {
	var flags []string
	pr, pok := prev.Severity.Rank()
	cr, cok := cur.Severity.Rank()
	if pok && cok && prev.SeverityQuality == model.QualityMapped && cur.SeverityQuality == model.QualityMapped {
		switch {
		case cr > pr:
			flags = append(flags, model.ChangeSeverityIncreased)
		case cr < pr:
			flags = append(flags, model.ChangeSeverityDecreased)
		}
	}
	if metadataChanged(prev, cur) {
		flags = append(flags, model.ChangeMetadataChanged)
	}
	if len(flags) == 0 {
		return []string{model.ChangeUnchanged}
	}
	return flags
}

func metadataChanged(prev, cur model.Finding) bool {
	if prev.Title != cur.Title || prev.FilePath != cur.FilePath || prev.RuleID != cur.RuleID {
		return true
	}
	return false
}

// OverallStatus folds per-engine verdicts.
// A mix of comparable and not-comparable engines is partial.
// No comparable engine is not_comparable, which is not a failure.
func OverallStatus(parts []model.Comparability) model.ComparisonStatus {
	if len(parts) == 0 {
		return model.ComparisonNotComparable
	}
	comparable := 0
	blocked := 0
	for _, p := range parts {
		switch p {
		case model.ComparabilityComparable, model.ComparabilityWithWarnings:
			comparable++
		default:
			blocked++
		}
	}
	switch {
	case comparable == 0:
		return model.ComparisonNotComparable
	case blocked > 0:
		return model.ComparisonPartial
	default:
		return model.ComparisonCompleted
	}
}

// Counts tallies presence values.
func Counts(items []model.ComparisonItem) (n, p, missing, again int) {
	for _, it := range items {
		switch it.Presence {
		case model.PresenceNew:
			n++
		case model.PresencePersisting:
			p++
		case model.PresenceNotObserved:
			missing++
		case model.PresenceReappeared:
			again++
		}
	}
	return n, p, missing, again
}
