package sqlite

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/alexandrebouttierdev/secscanner/internal/model"
)

func TestMigrateTwiceAndConstraints(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "secscanner.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// Second open migrates again.
	path := filepath.Join(t.TempDir(), "again.db")
	first, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = first.Close()
	second, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()

	p, err := db.UpsertProject(ctx, "demo", "/work/demo")
	if err != nil {
		t.Fatal(err)
	}
	again, err := db.UpsertProject(ctx, "demo", "/work/demo")
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != p.ID {
		t.Fatal("project identity must follow the root path")
	}
	now := time.Now().UTC().Truncate(time.Second)
	sc := model.Scan{
		ID: model.NewID(), ProjectID: p.ID, TargetPath: "/work/demo", Status: model.RunRunning,
		StartedAt: now, CreatedAt: now, ConfigSnapshot: []byte(`{}`),
	}
	if err := db.InsertScan(ctx, sc); err != nil {
		t.Fatal(err)
	}
	f1 := model.Finding{
		ID: model.NewID(), ScanID: sc.ID, EngineName: "gitleaks", RuleID: "r", Category: "secret",
		Severity: model.SeverityUnknown, SeverityQuality: model.QualityUnknown,
		Title: "a", Description: "a", CreatedAt: now, Matchable: false,
	}
	f2 := f1
	f2.ID = model.NewID()
	f2.Title = "b"
	if err := db.InsertFindings(ctx, []model.Finding{f1, f2}); err != nil {
		t.Fatal("empty fingerprints must not collide")
	}
	match := f1
	match.ID = model.NewID()
	match.Matchable = true
	match.Fingerprint = "abc"
	match.Severity = model.SeverityHigh
	match.SeverityQuality = model.QualityMapped
	if err := db.InsertFindings(ctx, []model.Finding{match}); err != nil {
		t.Fatal(err)
	}
	dup := match
	dup.ID = model.NewID()
	if err := db.InsertFindings(ctx, []model.Finding{dup}); err == nil {
		t.Fatal("reliable fingerprints must be unique inside a scan and engine")
	}
	orphan := match
	orphan.ID = model.NewID()
	orphan.ScanID = model.NewID()
	orphan.Fingerprint = "other"
	if err := db.InsertFindings(ctx, []model.Finding{orphan}); err == nil {
		t.Fatal("foreign key must reject a finding without a scan")
	}
}

func TestRecoverKeepsAttemptCount(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "secscanner.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	p, err := db.UpsertProject(ctx, "demo", "/work/demo")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	sc := model.Scan{ID: model.NewID(), ProjectID: p.ID, TargetPath: "/work/demo", Status: model.RunCompleted, StartedAt: now, FinishedAt: now, CreatedAt: now, ConfigSnapshot: []byte(`{}`)}
	if err := db.InsertScan(ctx, sc); err != nil {
		t.Fatal(err)
	}
	running := model.Comparison{
		ID: model.NewID(), ProjectID: p.ID, CurrentScanID: sc.ID, Mode: model.ComparisonAutomatic,
		Status: model.ComparisonRunning, AttemptCount: 2, MaxAttempts: 3, CreatedAt: now, StartedAt: now,
	}
	if err := db.EnqueueComparison(ctx, running); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.Exec(`UPDATE scan_comparisons SET status = 'running', attempt_count = 2 WHERE id = ?`, running.ID); err != nil {
		t.Fatal(err)
	}
	exhausted := running
	exhausted.ID = model.NewID()
	exhausted.Status = model.ComparisonPending
	if err := db.EnqueueComparison(ctx, exhausted); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.Exec(`UPDATE scan_comparisons SET status = 'running', attempt_count = 3 WHERE id = ?`, exhausted.ID); err != nil {
		t.Fatal(err)
	}
	requeued, failed, err := db.RecoverComparisons(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if requeued != 1 || failed != 1 {
		t.Fatalf("requeued %d failed %d", requeued, failed)
	}
	got, err := db.GetComparison(ctx, running.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.ComparisonPending || got.AttemptCount != 2 {
		t.Fatalf("attempt counter must survive recovery: %+v", got)
	}
	dead, err := db.GetComparison(ctx, exhausted.ID)
	if err != nil {
		t.Fatal(err)
	}
	if dead.Status != model.ComparisonFailed || dead.AttemptCount != 3 {
		t.Fatalf("%+v", dead)
	}
}

func TestRepeatedComparisonInsertsANewRow(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "secscanner.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	p, err := db.UpsertProject(ctx, "demo", "/work/demo")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	sc := model.Scan{ID: model.NewID(), ProjectID: p.ID, TargetPath: "/work/demo", Status: model.RunCompleted, StartedAt: now, FinishedAt: now, CreatedAt: now, ConfigSnapshot: []byte(`{}`)}
	if err := db.InsertScan(ctx, sc); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := db.EnqueueComparison(ctx, model.Comparison{
			ProjectID: p.ID, CurrentScanID: sc.ID, Mode: model.ComparisonManual, Status: model.ComparisonPending, CreatedAt: now.Add(time.Duration(i) * time.Second),
		}); err != nil {
			t.Fatal(err)
		}
	}
	list, err := db.ListComparisons(ctx, p.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("got %d", len(list))
	}
}
