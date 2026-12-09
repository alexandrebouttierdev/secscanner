package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alexandrebouttierdev/secscanner/internal/comparison"
	"github.com/alexandrebouttierdev/secscanner/internal/config"
	"github.com/alexandrebouttierdev/secscanner/internal/engine/gitleaks"
	"github.com/alexandrebouttierdev/secscanner/internal/engine/registry"
	"github.com/alexandrebouttierdev/secscanner/internal/logging"
	"github.com/alexandrebouttierdev/secscanner/internal/model"
	"github.com/alexandrebouttierdev/secscanner/internal/storage/sqlite"
	"github.com/alexandrebouttierdev/secscanner/internal/vulnerability"
)

type scripted struct {
	mu    sync.Mutex
	calls map[string]int
}

func (s *scripted) Enabled(requested []string) ([]string, []string) {
	if len(requested) == 0 {
		return []string{"gitleaks", "trivy"}, nil
	}
	return requested, nil
}

func (s *scripted) Run(ctx context.Context, name, target string) (registry.Output, error) {
	switch name {
	case "trivy":
		return registry.Output{}, registry.ErrUnavailable
	case "slow":
		<-ctx.Done()
		return registry.Output{}, ctx.Err()
	case "gitleaks":
		s.mu.Lock()
		s.calls[name]++
		n := s.calls[name]
		s.mu.Unlock()
		if n%2 == 0 {
			return registry.Output{Raw: []byte(`[]`), Version: "8.18.0"}, nil
		}
		raw := []byte(`[{"Description":"Example key","StartLine":3,"EndLine":3,"Secret":"AKIAIOSFODNN7EXAMPLE","Match":"AKIAIOSFODNN7EXAMPLE","File":"app.env","RuleID":"aws-access-key"}]`)
		findings, err := gitleaks.Adapter{}.Parse(target, raw, 20)
		return registry.Output{Findings: findings, Raw: raw, Version: "8.18.0"}, err
	default:
		return registry.Output{}, registry.ErrUnavailable
	}
}

func newDB(t *testing.T) *sqlite.Store {
	t.Helper()
	db, err := sqlite.Open(filepath.Join(t.TempDir(), "secscanner.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestPartialScanKeepsFindingsAndDoesNotResolveOnAbsence(t *testing.T) {
	ctx := context.Background()
	db := newDB(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app.env"), []byte("example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	vulns := &vulnerability.Service{DB: db}
	cmp := &comparison.Service{DB: db}
	eng := &scripted{calls: map[string]int{}}
	cfg := config.Default()
	c := &Coordinator{
		DB: db, Engines: eng, Vulns: vulns, Cfg: cfg, Artifacts: t.TempDir(), Log: logging.Discard(),
		EnqueueComparison: func(ctx context.Context, projectID, scanID string) error {
			ok, err := db.HasPriorReliable(ctx, projectID, scanID)
			if err != nil || !ok {
				return err
			}
			return db.EnqueueComparison(ctx, model.Comparison{
				ProjectID: projectID, CurrentScanID: scanID, Mode: model.ComparisonAutomatic,
				Status: model.ComparisonPending, CreatedAt: time.Now(), MaxAttempts: 3,
			})
		},
	}
	id1, events, err := c.Start(ctx, dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	waitDone(t, events)
	sc, err := db.GetScan(ctx, id1)
	if err != nil {
		t.Fatal(err)
	}
	if sc.Status != model.RunCompletedWithWarnings {
		t.Fatalf("status %s", sc.Status)
	}
	engines, _ := db.ListScanEngines(ctx, id1)
	var sawUnavailable, sawCompleted bool
	for _, e := range engines {
		if e.EngineName == "trivy" && e.Status == model.RunUnavailable {
			sawUnavailable = true
		}
		if e.EngineName == "gitleaks" && e.Status == model.RunCompleted && e.Reliable {
			sawCompleted = true
		}
	}
	if !sawUnavailable || !sawCompleted {
		t.Fatalf("%+v", engines)
	}
	findings, err := db.ListFindings(ctx, id1, "", false)
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings %+v %v", findings, err)
	}
	artPath := filepath.Join(c.Artifacts, id1, "gitleaks.sanitized.json")
	body, err := os.ReadFile(artPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "AKIAIOSFODNN7EXAMPLE") {
		t.Fatal(string(body))
	}
	records, err := db.ListVulnerabilities(ctx, sc.ProjectID)
	if err != nil || len(records) != 1 || records[0].Status != model.VulnOpen {
		t.Fatalf("%+v %v", records, err)
	}

	id2, events, err := c.Start(ctx, dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	waitDone(t, events)
	list, err := db.ListComparisons(ctx, sc.ProjectID, 10)
	if err != nil || len(list) != 1 {
		t.Fatalf("comparisons %+v %v", list, err)
	}
	claimed, ok, err := db.Claim(ctx, time.Now().Add(time.Second))
	if err != nil || !ok {
		t.Fatal(err, ok)
	}
	if err := cmp.Execute(ctx, claimed); err != nil {
		t.Fatal(err)
	}
	detail, err := db.GetComparison(ctx, claimed.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Status != model.ComparisonPartial {
		t.Fatalf("status %s warnings %v", detail.Status, detail.Warnings)
	}
	items, err := db.ListComparisonItems(ctx, claimed.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Presence != model.PresenceNotObserved {
		t.Fatalf("%+v", items)
	}
	records, _ = db.ListVulnerabilities(ctx, sc.ProjectID)
	if records[0].Status != model.VulnOpen {
		t.Fatal("not_observed must not resolve the vulnerability")
	}
	if err := vulns.Transition(ctx, records[0].ID, model.VulnResolved, "corrigé manuellement", time.Now(), 0); err != nil {
		t.Fatal(err)
	}

	id3, events, err := c.Start(ctx, dir, []string{"gitleaks"})
	if err != nil {
		t.Fatal(err)
	}
	waitDone(t, events)
	_ = id2
	records, _ = db.ListVulnerabilities(ctx, sc.ProjectID)
	if records[0].Status != model.VulnOpen {
		t.Fatalf("reappearance must reopen, got %s", records[0].Status)
	}
	hist, err := db.VulnHistory(ctx, records[0].ID)
	if err != nil || len(hist) < 3 {
		t.Fatalf("history %+v %v", hist, err)
	}

	// A second comparison of the same situation is a new row.
	if err := db.EnqueueComparison(ctx, model.Comparison{
		ProjectID: sc.ProjectID, BaselineScanID: id1, CurrentScanID: id3,
		Mode: model.ComparisonManual, Status: model.ComparisonPending, CreatedAt: time.Now(), MaxAttempts: 3,
	}); err != nil {
		t.Fatal(err)
	}
	again, ok, err := db.Claim(ctx, time.Now().Add(time.Second))
	if err != nil || !ok {
		t.Fatal(err)
	}
	if again.ID == claimed.ID {
		t.Fatal("comparisons must not be overwritten")
	}
	if err := cmp.Execute(ctx, again); err != nil {
		t.Fatal(err)
	}
	all, err := db.ListComparisons(ctx, sc.ProjectID, 10)
	if err != nil || len(all) < 2 {
		t.Fatalf("%d %v", len(all), err)
	}
}

func TestCancelKeepsFinishedEngine(t *testing.T) {
	ctx := context.Background()
	db := newDB(t)
	dir := t.TempDir()
	eng := &scripted{calls: map[string]int{}}
	cfg := config.Default()
	c := &Coordinator{
		DB: db, Engines: eng, Vulns: &vulnerability.Service{DB: db}, Cfg: cfg,
		Artifacts: t.TempDir(), Log: logging.Discard(),
	}
	// Run the slow engine beside one that finishes. Cancel once the fast one is done.
	id, events, err := c.Start(ctx, dir, []string{"gitleaks", "slow"})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.After(5 * time.Second)
	for {
		select {
		case ev, ok := <-events:
			if !ok {
				t.Fatal("closed before cancel")
			}
			if ev.Engine == "gitleaks" && ev.Status == model.RunCompleted {
				c.Cancel(id)
			}
			if ev.Done {
				if ev.ScanStatus != model.RunCancelled {
					t.Fatalf("scan %s", ev.ScanStatus)
				}
				engines, err := db.ListScanEngines(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				for _, e := range engines {
					if e.EngineName == "gitleaks" && e.Status != model.RunCompleted {
						t.Fatalf("finished engine must stay completed: %+v", e)
					}
					if e.EngineName == "slow" && e.Status != model.RunCancelled && e.Status != model.RunSkipped {
						t.Fatalf("slow engine: %+v", e)
					}
				}
				findings, _ := db.ListFindings(ctx, id, "gitleaks", false)
				if len(findings) != 1 {
					t.Fatal("partial results must be kept")
				}
				return
			}
		case <-deadline:
			t.Fatal("timeout waiting for cancel")
		}
	}
}

func waitDone(t *testing.T, events <-chan Event) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case ev, ok := <-events:
			if !ok {
				t.Fatal("channel closed without a terminal event")
			}
			if ev.Done {
				return
			}
		case <-deadline:
			t.Fatal("scan did not finish")
		}
	}
}
