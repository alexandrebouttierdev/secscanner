// Package score computes a local, documented figure from open findings.
// It is not a certification and it does not hide unknown severities.
package score

import "github.com/alexandrebouttierdev/secscanner/internal/model"

// Weights are subtracted from 100. Info does not move the score.
// Unknown is subtracted so a missing severity is not treated as clean.
const (
	WeightCritical = 25
	WeightHigh     = 10
	WeightMedium   = 4
	WeightLow      = 1
	WeightUnknown  = 2
	Ceiling        = 100
)

// Breakdown is the arithmetic behind one score.
type Breakdown struct {
	Value    int
	Critical int
	High     int
	Medium   int
	Low      int
	Info     int
	Unknown  int
}

// Compute applies the weights. The result is never negative and never above 100.
func Compute(counts map[model.Severity]int) Breakdown {
	b := Breakdown{
		Critical: counts[model.SeverityCritical],
		High:     counts[model.SeverityHigh],
		Medium:   counts[model.SeverityMedium],
		Low:      counts[model.SeverityLow],
		Info:     counts[model.SeverityInfo],
		Unknown:  counts[model.SeverityUnknown],
	}
	n := Ceiling - b.Critical*WeightCritical - b.High*WeightHigh - b.Medium*WeightMedium - b.Low*WeightLow - b.Unknown*WeightUnknown
	if n < 0 {
		n = 0
	}
	if n > Ceiling {
		n = Ceiling
	}
	b.Value = n
	return b
}

// FromFindings counts a scan export. Every finding is included once.
func FromFindings(findings []model.Finding) Breakdown {
	counts := map[model.Severity]int{}
	for _, f := range findings {
		if f.SeverityQuality == model.QualityMapped && f.Severity.IsBusiness() {
			counts[f.Severity]++
			continue
		}
		counts[model.SeverityUnknown]++
	}
	return Compute(counts)
}

// FromOpenVulnerabilities counts lifecycle records that are still Open.
// Accepted risk, false positive and resolved do not move the score.
func FromOpenVulnerabilities(vs []model.Vulnerability) Breakdown {
	counts := map[model.Severity]int{}
	for _, v := range vs {
		if v.Status != model.VulnOpen {
			continue
		}
		if v.Severity.IsBusiness() {
			counts[v.Severity]++
			continue
		}
		counts[model.SeverityUnknown]++
	}
	return Compute(counts)
}
