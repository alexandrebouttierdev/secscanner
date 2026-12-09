// Package policy evaluates local ceilings on open vulnerabilities.
// A failed policy does not mark a vulnerability resolved and does not
// change the scan status.
package policy

import (
	"fmt"

	"github.com/alexandrebouttierdev/secscanner/internal/model"
)

const (
	Compliant    = "compliant"
	NonCompliant = "non_compliant"
	Incomplete   = "incomplete"
)

// Limits come from the configuration.
type Limits struct {
	MaxOpenCritical int
	MaxOpenHigh     int
}

// Verdict is the compliance result. Incomplete means an unknown severity
// is still open, so the ceilings alone would overstate assurance.
type Verdict struct {
	Status  string
	Reasons []string
}

// Evaluate counts open records only.
func Evaluate(vs []model.Vulnerability, limits Limits) Verdict {
	var critical, high, unknown int
	for _, v := range vs {
		if v.Status != model.VulnOpen {
			continue
		}
		switch {
		case v.Severity == model.SeverityCritical:
			critical++
		case v.Severity == model.SeverityHigh:
			high++
		case !v.Severity.IsBusiness():
			unknown++
		}
	}
	var reasons []string
	if critical > limits.MaxOpenCritical {
		reasons = append(reasons, fmt.Sprintf("vulnérabilités Critical ouvertes : %d, plafond %d", critical, limits.MaxOpenCritical))
	}
	if high > limits.MaxOpenHigh {
		reasons = append(reasons, fmt.Sprintf("vulnérabilités High ouvertes : %d, plafond %d", high, limits.MaxOpenHigh))
	}
	if len(reasons) > 0 {
		if unknown > 0 {
			reasons = append(reasons, fmt.Sprintf("sévérités inconnues ouvertes : %d", unknown))
		}
		return Verdict{Status: NonCompliant, Reasons: reasons}
	}
	if unknown > 0 {
		return Verdict{
			Status:  Incomplete,
			Reasons: []string{fmt.Sprintf("sévérités inconnues ouvertes : %d, la conformité reste incomplète", unknown)},
		}
	}
	return Verdict{Status: Compliant}
}
