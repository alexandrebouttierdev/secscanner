// Package model holds the shared domain types of the scanner.
// Status values match the vocabulary fixed in the specifications.
package model

import (
	"encoding/json"
	"time"
)

// TimeLayout is the stored timestamp format. Fixed width so lexical order
// matches chronological order.
const TimeLayout = "2006-01-02T15:04:05.000000000Z"

// AlgorithmVersion identifies the comparison implementation persisted with
// every comparison row. Bump it when matching semantics change.
const AlgorithmVersion = "v1"

// AppVersion is the scanner release printed by the CLI and written into reports.
const AppVersion = "0.3.0"

func FormatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(TimeLayout)
}

func ParseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	return time.Parse(TimeLayout, s)
}

// Availability is the detected state of an engine on this machine.
type Availability string

const (
	AvailabilityAvailable   Availability = "available"
	AvailabilityUnavailable Availability = "unavailable"
	AvailabilityUnsupported Availability = "unsupported"
	AvailabilityError       Availability = "error"
)

// RunStatus is the outcome of one engine inside a scan, and also the
// outcome of a scan as a whole. The same vocabulary is used on purpose:
// the specifications list one set of values.
type RunStatus string

const (
	RunPending               RunStatus = "pending"
	RunRunning               RunStatus = "running"
	RunCompleted             RunStatus = "completed"
	RunCompletedWithWarnings RunStatus = "completed_with_warnings"
	RunFailed                RunStatus = "failed"
	RunCancelled             RunStatus = "cancelled"
	RunSkipped               RunStatus = "skipped"
	RunUnavailable           RunStatus = "unavailable"
)

// Terminal reports whether a run status will not change anymore.
func (s RunStatus) Terminal() bool {
	switch s {
	case RunCompleted, RunCompletedWithWarnings, RunFailed, RunCancelled, RunSkipped, RunUnavailable:
		return true
	default:
		return false
	}
}

// Reliable is true only when the engine finished and its findings can be
// used as a comparison baseline. A failed, cancelled, skipped or missing
// engine is never reliable.
func (s RunStatus) Reliable() bool {
	return s == RunCompleted
}

// ComparableScan is true when an automatic comparison may be scheduled.
// Cancelled and failed scans stay out of automatic comparison.
func (s RunStatus) ComparableScan() bool {
	return s == RunCompleted || s == RunCompletedWithWarnings
}

// Severity is the five-level business scale. The zero value is not a
// severity: missing source data stays Unknown and is stored apart from
// the business scale.
type Severity string

const (
	SeverityCritical Severity = "Critical"
	SeverityHigh     Severity = "High"
	SeverityMedium   Severity = "Medium"
	SeverityLow      Severity = "Low"
	SeverityInfo     Severity = "Info"
	SeverityUnknown  Severity = "unknown"
)

// IsBusiness reports whether s is one of the five official levels.
func (s Severity) IsBusiness() bool {
	switch s {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo:
		return true
	default:
		return false
	}
}

// Rank orders business severities. Unknown has no rank.
func (s Severity) Rank() (int, bool) {
	switch s {
	case SeverityInfo:
		return 0, true
	case SeverityLow:
		return 1, true
	case SeverityMedium:
		return 2, true
	case SeverityHigh:
		return 3, true
	case SeverityCritical:
		return 4, true
	default:
		return 0, false
	}
}

// SeverityQuality records whether a business severity was mapped from the
// engine output or left unknown. It is not a sixth business level.
type SeverityQuality string

const (
	QualityMapped  SeverityQuality = "mapped"
	QualityUnknown SeverityQuality = "unknown"
)

// VulnStatus is the lifecycle of a vulnerability, stored apart from findings.
type VulnStatus string

const (
	VulnOpen          VulnStatus = "Open"
	VulnAcceptedRisk  VulnStatus = "Accepted Risk"
	VulnFalsePositive VulnStatus = "False Positive"
	VulnResolved      VulnStatus = "Resolved"
)

// Valid reports whether s is a known lifecycle status.
func (s VulnStatus) Valid() bool {
	switch s {
	case VulnOpen, VulnAcceptedRisk, VulnFalsePositive, VulnResolved:
		return true
	default:
		return false
	}
}

// NeedsJustification is true for statuses a person must explain.
func (s VulnStatus) NeedsJustification() bool {
	switch s {
	case VulnAcceptedRisk, VulnFalsePositive, VulnResolved:
		return true
	default:
		return false
	}
}

// Presence is how a fingerprint sits between a baseline and a current scan.
type Presence string

const (
	PresenceNew         Presence = "new"
	PresencePersisting  Presence = "persisting"
	PresenceNotObserved Presence = "not_observed"
	PresenceReappeared  Presence = "reappeared"
)

// Change flags. Several may apply to one persisting finding.
const (
	ChangeSeverityIncreased = "severity_increased"
	ChangeSeverityDecreased = "severity_decreased"
	ChangeMetadataChanged   = "metadata_changed"
	ChangeUnchanged         = "unchanged"
)

// Comparability is the per-engine comparison verdict.
type Comparability string

const (
	ComparabilityComparable    Comparability = "comparable"
	ComparabilityWithWarnings  Comparability = "comparable_with_warnings"
	ComparabilityNotComparable Comparability = "not_comparable"
)

// ComparisonStatus is the overall comparison task status.
type ComparisonStatus string

const (
	ComparisonPending       ComparisonStatus = "pending"
	ComparisonRunning       ComparisonStatus = "running"
	ComparisonCompleted     ComparisonStatus = "completed"
	ComparisonPartial       ComparisonStatus = "partial"
	ComparisonFailed        ComparisonStatus = "failed"
	ComparisonNotComparable ComparisonStatus = "not_comparable"
)

// ComparisonMode distinguishes automatic and manual runs.
type ComparisonMode string

const (
	ComparisonAutomatic ComparisonMode = "automatic"
	ComparisonManual    ComparisonMode = "manual"
)

// Actor records who changed a vulnerability status.
type Actor string

const (
	ActorUser    Actor = "user"
	ActorScanner Actor = "scanner"
	ActorSystem  Actor = "system"
)

// Reference is a stable external identifier (CVE, CWE, OWASP, URL).
type Reference struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// Occurrence is one location grouped under a single finding.
// The fingerprint does not depend on line numbers; locations stay here
// so a moved line does not look like a new vulnerability.
type Occurrence struct {
	File      string `json:"file,omitempty"`
	StartLine int    `json:"start_line,omitempty"`
	EndLine   int    `json:"end_line,omitempty"`
}

// Finding is one normalized observation belonging to a single scan.
// Findings are immutable. Lifecycle lives on vulnerability records.
type Finding struct {
	ID              string
	ScanID          string
	EngineName      string
	RuleID          string
	Category        string
	Severity        Severity
	SeverityQuality SeverityQuality
	Title           string
	Description     string
	FilePath        string
	StartLine       int
	EndLine         int
	Fingerprint     string
	Matchable       bool
	References      []Reference
	Metadata        map[string]any
	CreatedAt       time.Time
}

// MetadataJSON returns the metadata document stored beside the finding.
func (f Finding) MetadataJSON() ([]byte, error) {
	if f.Metadata == nil {
		return []byte("{}"), nil
	}
	return json.Marshal(f.Metadata)
}

// ReferencesJSON returns the references document.
func (f Finding) ReferencesJSON() ([]byte, error) {
	refs := f.References
	if refs == nil {
		refs = []Reference{}
	}
	return json.Marshal(refs)
}

// Project is a local directory the user has scanned.
type Project struct {
	ID        string
	Name      string
	RootPath  string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// Scan is one execution against a project.
type Scan struct {
	ID             string
	ProjectID      string
	TargetPath     string
	Status         RunStatus
	StartedAt      time.Time
	FinishedAt     time.Time
	CreatedAt      time.Time
	ErrorMessage   string
	ConfigSnapshot json.RawMessage
	Partial        bool
}

// ScanEngine is the result of one engine inside a scan.
type ScanEngine struct {
	ID            string
	ScanID        string
	EngineName    string
	Status        RunStatus
	Version       string
	StartedAt     time.Time
	FinishedAt    time.Time
	ErrorCode     string
	ErrorMessage  string
	FindingsCount int
	Warnings      []string
	Reliable      bool
}

// Artifact is a pointer to a sanitized engine JSON file.
type Artifact struct {
	ID           string
	ScanEngineID string
	RelativePath string
	SHA256       string
	SizeBytes    int64
	Sanitized    bool
	CreatedAt    time.Time
}

// GitMeta is read from files under .git. No git binary is executed.
type GitMeta struct {
	Branch string
	Commit string
}

// Discovery is what the walker learned without executing the project.
type Discovery struct {
	Languages []string `json:"languages"`
	Manifests []string `json:"manifests"`
	IaC       []string `json:"iac"`
	FilesSeen int      `json:"files_seen"`
	Truncated bool     `json:"truncated"`
}

// ScanMetadata is the optional 1:1 context of a scan.
type ScanMetadata struct {
	ScanID    string
	Discovery Discovery
	Git       GitMeta
}

// Comparison is one persisted comparison execution.
type Comparison struct {
	ID               string
	ProjectID        string
	BaselineScanID   string
	CurrentScanID    string
	Mode             ComparisonMode
	Status           ComparisonStatus
	AlgorithmVersion string
	Warnings         []string
	AttemptCount     int
	MaxAttempts      int
	LastAttemptAt    time.Time
	NextRetryAt      time.Time
	ErrorCode        string
	ErrorMessage     string
	CountNew         int
	CountPersisting  int
	CountNotObserved int
	CountReappeared  int
	CreatedAt        time.Time
	StartedAt        time.Time
	FinishedAt       time.Time
}

// ComparisonEngine is the per-engine verdict inside a comparison.
type ComparisonEngine struct {
	ID                   string
	ComparisonID         string
	EngineName           string
	BaselineScanEngineID string
	CurrentScanEngineID  string
	Comparability        Comparability
	BaselineVersion      string
	CurrentVersion       string
	Warnings             []string
	CountNew             int
	CountPersisting      int
	CountNotObserved     int
	CountReappeared      int
}

// ComparisonItem is one fingerprint inside a comparison.
type ComparisonItem struct {
	ID                string
	ComparisonID      string
	EngineName        string
	Fingerprint       string
	PreviousFindingID string
	CurrentFindingID  string
	Presence          Presence
	ChangeFlags       []string
	PreviousSeverity  string
	CurrentSeverity   string
	CreatedAt         time.Time
}

// Vulnerability is the logical identity of a finding across scans.
type Vulnerability struct {
	ID            string
	ProjectID     string
	EngineName    string
	Fingerprint   string
	Status        VulnStatus
	Justification string
	Assignee      string
	FirstSeenAt   time.Time
	LastSeenAt    time.Time
	ResolvedAt    time.Time
	ExpiresAt     time.Time
	Title         string
	Severity      Severity
	FilePath      string
}

// VulnHistory is one status transition.
type VulnHistory struct {
	ID              string
	VulnerabilityID string
	OldStatus       string
	NewStatus       VulnStatus
	Justification   string
	Actor           Actor
	CreatedAt       time.Time
}

// EngineInfo describes a known engine for the registry and the TUI.
type EngineInfo struct {
	Name         string
	Domain       string
	Binary       string
	Timeout      time.Duration
	Availability Availability
	Version      string
	Path         string
	Message      string
	InstallHint  string
	Enabled      bool
}
