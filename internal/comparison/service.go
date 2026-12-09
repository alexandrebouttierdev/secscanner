package comparison

import (
	"context"
	"time"

	"github.com/alexandrebouttierdev/secscanner/internal/model"
	"github.com/alexandrebouttierdev/secscanner/internal/storage/sqlite"
)

// Service loads scans and persists one comparison execution.
type Service struct {
	DB *sqlite.Store
}

// Execute computes cmp and stores the result. The calculation is not wrapped
// in a SQLite transaction. A comparison error never changes the scan status.
func (s *Service) Execute(ctx context.Context, cmp model.Comparison) error {
	current, err := s.DB.GetScan(ctx, cmp.CurrentScanID)
	if err != nil {
		return Classify(err)
	}
	engines, err := s.DB.ListScanEngines(ctx, cmp.CurrentScanID)
	if err != nil {
		return Classify(err)
	}
	curBranch := branchOf(ctx, s.DB, cmp.CurrentScanID)

	var (
		engineRows []model.ComparisonEngine
		items      []model.ComparisonItem
		parts      []model.Comparability
		warnings   []string
		baselines  = map[string]struct{}{}
	)
	for _, eng := range engines {
		in := EngineInput{
			Name:            eng.EngineName,
			CurrentStatus:   eng.Status,
			CurrentReliable: eng.Reliable && eng.Status == model.RunCompleted,
			CurrentVersion:  eng.Version,
			SamePath:        true,
			SameBranch:      true,
			SeenEarlier:     map[string]bool{},
		}
		var baselineEngineID, baselineScanID, baselineVersion string
		if in.CurrentReliable {
			findings, err := s.DB.ListFindings(ctx, current.ID, eng.EngineName, true)
			if err != nil {
				return Classify(err)
			}
			in.Current = findings
			switch {
			case cmp.Mode == model.ComparisonManual && cmp.BaselineScanID != "":
				baselineScanID = cmp.BaselineScanID
				baselineEngineID, baselineVersion, err = s.useBaselineScan(ctx, &in, cmp.BaselineScanID, eng.EngineName, current.TargetPath, curBranch)
			default:
				b, ok, berr := s.DB.LatestBaseline(ctx, cmp.ProjectID, eng.EngineName, current.ID, current.FinishedAt)
				if berr != nil {
					return Classify(berr)
				}
				if ok {
					baselineScanID = b.ScanID
					baselineEngineID = b.EngineID
					baselineVersion = b.Version
					err = s.useFoundBaseline(ctx, &in, b, current.TargetPath, curBranch)
				}
			}
			if err != nil {
				return err
			}
			if err := s.markReappeared(ctx, &in, cmp.ProjectID, baselineTime(ctx, s.DB, baselineScanID, current.FinishedAt)); err != nil {
				return err
			}
		}
		out := CompareEngine(in)
		if out.Comparability != model.ComparabilityNotComparable && baselineScanID != "" {
			baselines[baselineScanID] = struct{}{}
		}
		row := model.ComparisonEngine{
			ID:                   model.NewID(),
			ComparisonID:         cmp.ID,
			EngineName:           eng.EngineName,
			CurrentScanEngineID:  eng.ID,
			BaselineScanEngineID: baselineEngineID,
			Comparability:        out.Comparability,
			CurrentVersion:       eng.Version,
			BaselineVersion:      baselineVersion,
			Warnings:             out.Warnings,
		}
		n, p, miss, again := Counts(out.Items)
		row.CountNew, row.CountPersisting, row.CountNotObserved, row.CountReappeared = n, p, miss, again
		engineRows = append(engineRows, row)
		for _, it := range out.Items {
			it.ID = model.NewID()
			it.ComparisonID = cmp.ID
			items = append(items, it)
		}
		parts = append(parts, out.Comparability)
		warnings = append(warnings, out.Warnings...)
	}
	cmp.Status = OverallStatus(parts)
	cmp.Warnings = warnings
	cmp.CountNew, cmp.CountPersisting, cmp.CountNotObserved, cmp.CountReappeared = Counts(items)
	cmp.FinishedAt = time.Now()
	if cmp.Mode == model.ComparisonAutomatic && len(baselines) == 1 {
		for id := range baselines {
			cmp.BaselineScanID = id
		}
	}
	if err := s.DB.CompleteComparison(ctx, cmp, engineRows, items); err != nil {
		return Classify(err)
	}
	return nil
}

func (s *Service) useFoundBaseline(ctx context.Context, in *EngineInput, b sqlite.Baseline, currentPath, currentBranch string) error {
	in.BaselineFound = true
	in.BaselineVersion = b.Version
	in.SamePath = b.TargetPath == currentPath
	in.SameBranch = sameBranch(b.Branch, currentBranch)
	findings, err := s.DB.ListFindings(ctx, b.ScanID, in.Name, true)
	if err != nil {
		return Classify(err)
	}
	in.Baseline = findings
	return nil
}

func (s *Service) useBaselineScan(ctx context.Context, in *EngineInput, scanID, engineName, currentPath, currentBranch string) (engineID, version string, err error) {
	engines, err := s.DB.ListScanEngines(ctx, scanID)
	if err != nil {
		return "", "", Classify(err)
	}
	var found *model.ScanEngine
	for i := range engines {
		if engines[i].EngineName == engineName {
			found = &engines[i]
			break
		}
	}
	if found == nil || !found.Reliable || found.Status != model.RunCompleted {
		in.BaselineFound = false
		return "", "", nil
	}
	baseScan, err := s.DB.GetScan(ctx, scanID)
	if err != nil {
		return "", "", Classify(err)
	}
	b := sqlite.Baseline{
		ScanID:     scanID,
		EngineID:   found.ID,
		Version:    found.Version,
		TargetPath: baseScan.TargetPath,
		Branch:     branchOf(ctx, s.DB, scanID),
		FinishedAt: baseScan.FinishedAt,
	}
	if err := s.useFoundBaseline(ctx, in, b, currentPath, currentBranch); err != nil {
		return "", "", err
	}
	return found.ID, found.Version, nil
}

func (s *Service) markReappeared(ctx context.Context, in *EngineInput, projectID string, before time.Time) error {
	if !in.BaselineFound || before.IsZero() {
		return nil
	}
	base := map[string]struct{}{}
	for _, f := range in.Baseline {
		base[f.Fingerprint] = struct{}{}
	}
	for _, f := range in.Current {
		if _, ok := base[f.Fingerprint]; ok {
			continue
		}
		seen, err := s.DB.FingerprintSeenBefore(ctx, projectID, in.Name, f.Fingerprint, before)
		if err != nil {
			return Classify(err)
		}
		if seen {
			in.SeenEarlier[f.Fingerprint] = true
		}
	}
	return nil
}

func branchOf(ctx context.Context, db *sqlite.Store, scanID string) string {
	m, err := db.GetMetadata(ctx, scanID)
	if err != nil {
		return ""
	}
	return m.Git.Branch
}

func baselineTime(ctx context.Context, db *sqlite.Store, scanID string, fallback time.Time) time.Time {
	if scanID == "" {
		return fallback
	}
	sc, err := db.GetScan(ctx, scanID)
	if err != nil || sc.FinishedAt.IsZero() {
		return fallback
	}
	return sc.FinishedAt
}

func sameBranch(a, b string) bool {
	if a == "" || b == "" {
		return a == b
	}
	return a == b
}
