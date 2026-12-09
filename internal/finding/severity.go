package finding

import (
	"strings"

	"github.com/alexandrebouttierdev/secscanner/internal/model"
)

// Mapped is a business severity together with its data-quality flag.
type Mapped struct {
	Severity model.Severity
	Quality  model.SeverityQuality
}

func known(s model.Severity) Mapped {
	return Mapped{Severity: s, Quality: model.QualityMapped}
}

func unknown() Mapped {
	return Mapped{Severity: model.SeverityUnknown, Quality: model.QualityUnknown}
}

// MapTrivy maps Trivy severities. UNKNOWN stays unknown: it is not Info.
func MapTrivy(source string) Mapped {
	switch strings.ToUpper(strings.TrimSpace(source)) {
	case "CRITICAL":
		return known(model.SeverityCritical)
	case "HIGH":
		return known(model.SeverityHigh)
	case "MEDIUM":
		return known(model.SeverityMedium)
	case "LOW":
		return known(model.SeverityLow)
	default:
		return unknown()
	}
}

// MapCheckov maps Checkov severities. A missing severity stays unknown.
func MapCheckov(source string) Mapped {
	switch strings.ToUpper(strings.TrimSpace(source)) {
	case "CRITICAL":
		return known(model.SeverityCritical)
	case "HIGH":
		return known(model.SeverityHigh)
	case "MEDIUM":
		return known(model.SeverityMedium)
	case "LOW":
		return known(model.SeverityLow)
	case "INFO", "INFORMATIONAL":
		return known(model.SeverityInfo)
	default:
		return unknown()
	}
}

// MapSemgrep prefers metadata.impact when the rule declares one, because
// Semgrep's CLI scale (ERROR, WARNING, INFO) is not the five-level scale.
// ERROR is High, not Critical. INFO is Info. An absent value stays unknown.
func MapSemgrep(cliSeverity, impact string) Mapped {
	switch strings.ToUpper(strings.TrimSpace(impact)) {
	case "CRITICAL":
		return known(model.SeverityCritical)
	case "HIGH":
		return known(model.SeverityHigh)
	case "MEDIUM":
		return known(model.SeverityMedium)
	case "LOW":
		return known(model.SeverityLow)
	}
	switch strings.ToUpper(strings.TrimSpace(cliSeverity)) {
	case "ERROR":
		return known(model.SeverityHigh)
	case "WARNING":
		return known(model.SeverityMedium)
	case "INFO":
		return known(model.SeverityInfo)
	default:
		return unknown()
	}
}

// MapGitleaks reads an optional tag. Gitleaks findings usually have no
// severity; those stay unknown rather than being labelled Info.
func MapGitleaks(tags []string) Mapped {
	for _, tag := range tags {
		switch strings.ToLower(strings.TrimSpace(tag)) {
		case "critical":
			return known(model.SeverityCritical)
		case "high":
			return known(model.SeverityHigh)
		case "medium":
			return known(model.SeverityMedium)
		case "low":
			return known(model.SeverityLow)
		case "info", "informational":
			return known(model.SeverityInfo)
		}
	}
	return unknown()
}
