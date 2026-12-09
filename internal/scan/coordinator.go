// Package scan orchestrates engines. It does not import the TUI.
package scan

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/alexandrebouttierdev/secscanner/internal/artifact"
	"github.com/alexandrebouttierdev/secscanner/internal/config"
	"github.com/alexandrebouttierdev/secscanner/internal/discovery"
	"github.com/alexandrebouttierdev/secscanner/internal/engine/registry"
	"github.com/alexandrebouttierdev/secscanner/internal/model"
	"github.com/alexandrebouttierdev/secscanner/internal/storage/sqlite"
	"github.com/alexandrebouttierdev/secscanner/internal/vulnerability"
)

// Engines is the subset of the registry the coordinator needs.
type Engines interface {
	Run(ctx context.Context, name, target string) (registry.Output, error)
	Enabled(requested []string) (names []string, unknown []string)
}

// Event is progress for the TUI. The channel is closed when the scan ends.
type Event struct {
	ScanID     string
	Engine     string
	Status     model.RunStatus
	Message    string
	Findings   int
	Done       bool
	ScanStatus model.RunStatus
}

// Coordinator runs at most the scans it is asked to start. Cancel stops one of them.
type Coordinator struct {
	DB        *sqlite.Store
	Engines   Engines
	Vulns     *vulnerability.Service
	Cfg       config.Config
	Artifacts string
	Log       *slog.Logger
	// EnqueueComparison is called after a finished, comparable scan.
	// It must not fail the scan when it returns an error.
	EnqueueComparison func(ctx context.Context, projectID, scanID string) error

	mu     sync.Mutex
	active map[string]*live
}

type live struct {
	cancel context.CancelFunc
	user   bool
}

// Start validates the directory, persists a running scan and returns immediately.
func (c *Coordinator) Start(parent context.Context, target string, requested []string) (string, <-chan Event, error) {
	abs, err := ValidateTarget(target)
	if err != nil {
		return "", nil, err
	}
	names, unknown := c.Engines.Enabled(requested)
	if len(unknown) > 0 {
		return "", nil, fmt.Errorf("moteur inconnu: %s", unknown[0])
	}
	if len(names) == 0 {
		return "", nil, fmt.Errorf("aucun moteur sélectionné")
	}
	disc, err := discovery.Inspect(abs)
	if err != nil {
		return "", nil, fmt.Errorf("découverte: %w", err)
	}
	git := discovery.ReadGit(abs)
	project, err := c.DB.UpsertProject(parent, filepath.Base(abs), abs)
	if err != nil {
		return "", nil, err
	}
	snap, _, err := c.Cfg.Snapshot()
	if err != nil {
		return "", nil, err
	}
	now := time.Now()
	sc := model.Scan{
		ID:             model.NewID(),
		ProjectID:      project.ID,
		TargetPath:     abs,
		Status:         model.RunRunning,
		StartedAt:      now,
		CreatedAt:      now,
		ConfigSnapshot: snap,
	}
	if err := c.DB.InsertScan(parent, sc); err != nil {
		return "", nil, err
	}
	if err := c.DB.InsertMetadata(parent, model.ScanMetadata{ScanID: sc.ID, Discovery: disc, Git: git}); err != nil {
		return "", nil, err
	}
	engines := make([]model.ScanEngine, 0, len(names))
	for _, name := range names {
		e := model.ScanEngine{
			ID:         model.NewID(),
			ScanID:     sc.ID,
			EngineName: name,
			Status:     model.RunPending,
		}
		if err := c.DB.InsertScanEngine(parent, e); err != nil {
			return "", nil, err
		}
		engines = append(engines, e)
	}
	events := make(chan Event, 32)
	ctx, cancel := context.WithTimeout(parent, c.Cfg.Scan.GlobalTimeout.Std())
	c.mu.Lock()
	if c.active == nil {
		c.active = map[string]*live{}
	}
	c.active[sc.ID] = &live{cancel: cancel}
	c.mu.Unlock()
	go c.run(ctx, sc, engines, events)
	return sc.ID, events, nil
}

// Cancel asks a running scan to stop. Engines already finished stay completed.
func (c *Coordinator) Cancel(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if live, ok := c.active[id]; ok {
		live.user = true
		live.cancel()
	}
}

func (c *Coordinator) userCancelled(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	live, ok := c.active[id]
	return ok && live.user
}

func (c *Coordinator) clear(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.active, id)
}

func (c *Coordinator) run(ctx context.Context, sc model.Scan, engines []model.ScanEngine, events chan Event) {
	defer close(events)
	defer c.clear(sc.ID)
	defer func() {
		c.mu.Lock()
		if live, ok := c.active[sc.ID]; ok && live.cancel != nil {
			live.cancel()
		}
		c.mu.Unlock()
	}()

	sem := make(chan struct{}, c.Cfg.Scan.MaxConcurrency)
	var wg sync.WaitGroup
	statuses := make([]model.RunStatus, len(engines))
	var persisted []model.Finding
	var mu sync.Mutex

	for i := range engines {
		if c.userCancelled(sc.ID) || ctx.Err() != nil && c.userCancelled(sc.ID) {
			statuses[i] = c.skip(ctx, engines[i], events)
			continue
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				if c.userCancelled(sc.ID) {
					statuses[i] = c.skip(ctx, engines[i], events)
					return
				}
			}
			if c.userCancelled(sc.ID) {
				statuses[i] = c.skip(ctx, engines[i], events)
				return
			}
			status, found := c.one(ctx, sc, &engines[i], events)
			mu.Lock()
			statuses[i] = status
			persisted = append(persisted, found...)
			mu.Unlock()
		}(i)
	}
	wg.Wait()

	cancelled := c.userCancelled(sc.ID)
	final := model.AggregateScanStatus(statuses, cancelled)
	partial := final != model.RunCompleted
	msg := ""
	if cancelled {
		msg = "annulé par l'utilisateur"
	} else if final == model.RunFailed {
		msg = "aucun résultat exploitable"
	} else if final == model.RunCompletedWithWarnings {
		msg = "analyse partielle"
	}
	finished := time.Now()
	if err := c.DB.FinishScan(context.Background(), sc.ID, final, partial, msg, finished); err != nil {
		c.Log.Error("clôture du scan", slog.String("scan", sc.ID), slog.String("err", err.Error()))
	}
	if len(persisted) > 0 && c.Vulns != nil {
		if err := c.Vulns.Observe(context.Background(), sc.ProjectID, persisted, finished); err != nil {
			c.Log.Error("suivi des vulnérabilités", slog.String("scan", sc.ID), slog.String("err", err.Error()))
		}
	}
	if final.ComparableScan() && c.EnqueueComparison != nil {
		if err := c.EnqueueComparison(context.Background(), sc.ProjectID, sc.ID); err != nil {
			c.Log.Error("file de comparaison", slog.String("scan", sc.ID), slog.String("err", err.Error()))
		}
	}
	send(events, Event{ScanID: sc.ID, Done: true, ScanStatus: final, Status: final, Message: msg})
}

func (c *Coordinator) skip(ctx context.Context, e model.ScanEngine, events chan Event) model.RunStatus {
	e.Status = model.RunSkipped
	e.FinishedAt = time.Now()
	e.ErrorCode = "skipped"
	e.ErrorMessage = "non démarré"
	_ = c.DB.UpdateScanEngine(context.Background(), e)
	send(events, Event{ScanID: e.ScanID, Engine: e.EngineName, Status: e.Status, Message: e.ErrorMessage})
	return e.Status
}

func (c *Coordinator) one(ctx context.Context, sc model.Scan, e *model.ScanEngine, events chan Event) (model.RunStatus, []model.Finding) {
	e.Status = model.RunRunning
	e.StartedAt = time.Now()
	if err := c.DB.UpdateScanEngine(context.Background(), *e); err != nil {
		c.Log.Error("moteur", slog.String("err", err.Error()))
	}
	send(events, Event{ScanID: sc.ID, Engine: e.EngineName, Status: model.RunRunning})

	out, err := c.Engines.Run(ctx, e.EngineName, sc.TargetPath)
	e.Version = out.Version
	e.Warnings = append(e.Warnings, out.Warnings...)
	e.FinishedAt = time.Now()
	if err != nil {
		if c.userCancelled(sc.ID) {
			e.Status = model.RunCancelled
			e.ErrorCode = "cancelled"
			e.ErrorMessage = "interrompu"
		} else if errors.Is(err, registry.ErrUnavailable) {
			e.Status = model.RunUnavailable
			e.ErrorCode = "unavailable"
			e.ErrorMessage = "non installé"
		} else {
			e.Status = model.RunFailed
			e.ErrorCode = "engine_failed"
			e.ErrorMessage = err.Error()
			if len(e.ErrorMessage) > 500 {
				e.ErrorMessage = e.ErrorMessage[:500]
			}
		}
		e.Reliable = false
		_ = c.DB.UpdateScanEngine(context.Background(), *e)
		send(events, Event{ScanID: sc.ID, Engine: e.EngineName, Status: e.Status, Message: e.ErrorMessage})
		return e.Status, nil
	}
	now := time.Now()
	for i := range out.Findings {
		out.Findings[i].ID = model.NewID()
		out.Findings[i].ScanID = sc.ID
		out.Findings[i].CreatedAt = now
	}
	if err := c.DB.InsertFindings(context.Background(), out.Findings); err != nil {
		e.Status = model.RunFailed
		e.ErrorCode = "persist"
		e.ErrorMessage = err.Error()
		e.Reliable = false
		_ = c.DB.UpdateScanEngine(context.Background(), *e)
		send(events, Event{ScanID: sc.ID, Engine: e.EngineName, Status: e.Status, Message: e.ErrorMessage})
		return e.Status, nil
	}
	body := out.Raw
	if len(body) == 0 {
		body = []byte(`[]`)
	}
	saved, err := artifact.Save(c.Artifacts, sc.ID, e.EngineName, body, c.Cfg.Scan.ArtifactLimitBytes)
	if err != nil {
		e.Status = model.RunFailed
		e.ErrorCode = "artifact"
		e.ErrorMessage = err.Error()
		e.Reliable = false
		e.FindingsCount = len(out.Findings)
		_ = c.DB.UpdateScanEngine(context.Background(), *e)
		send(events, Event{ScanID: sc.ID, Engine: e.EngineName, Status: e.Status, Message: e.ErrorMessage, Findings: len(out.Findings)})
		return e.Status, nil
	}
	_ = c.DB.InsertArtifact(context.Background(), model.Artifact{
		ID:           model.NewID(),
		ScanEngineID: e.ID,
		RelativePath: saved.RelativePath,
		SHA256:       saved.SHA256,
		SizeBytes:    saved.SizeBytes,
		Sanitized:    true,
		CreatedAt:    now,
	})
	e.Status = model.RunCompleted
	e.Reliable = true
	e.FindingsCount = len(out.Findings)
	_ = c.DB.UpdateScanEngine(context.Background(), *e)
	send(events, Event{ScanID: sc.ID, Engine: e.EngineName, Status: e.Status, Findings: len(out.Findings)})
	return e.Status, out.Findings
}

func send(events chan Event, ev Event) {
	if ev.Done {
		events <- ev
		return
	}
	select {
	case events <- ev:
	default:
	}
}

// ValidateTarget returns a cleaned absolute directory. The path is not executed.
func ValidateTarget(path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("chemin vide")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("chemin inaccessible: %w", err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("la cible doit être un répertoire")
	}
	return abs, nil
}
