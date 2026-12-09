// Package app is the use-case layer the TUI calls.
// Screens never open the database and never start engine binaries.
package app

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/alexandrebouttierdev/secscanner/internal/comparison"
	"github.com/alexandrebouttierdev/secscanner/internal/config"
	"github.com/alexandrebouttierdev/secscanner/internal/discovery"
	"github.com/alexandrebouttierdev/secscanner/internal/engine/install"
	"github.com/alexandrebouttierdev/secscanner/internal/engine/registry"
	"github.com/alexandrebouttierdev/secscanner/internal/instance"
	"github.com/alexandrebouttierdev/secscanner/internal/logging"
	"github.com/alexandrebouttierdev/secscanner/internal/model"
	"github.com/alexandrebouttierdev/secscanner/internal/platform"
	"github.com/alexandrebouttierdev/secscanner/internal/policy"
	"github.com/alexandrebouttierdev/secscanner/internal/report"
	"github.com/alexandrebouttierdev/secscanner/internal/scan"
	"github.com/alexandrebouttierdev/secscanner/internal/score"
	"github.com/alexandrebouttierdev/secscanner/internal/secrets"
	"github.com/alexandrebouttierdev/secscanner/internal/storage/sqlite"
	"github.com/alexandrebouttierdev/secscanner/internal/vulnerability"
)

// Dashboard is the home screen payload.
type Dashboard struct {
	Scans          int
	Severities     map[string]int
	VulnByStatus   map[string]int
	Recent         []sqlite.ScanListItem
	PendingCompare int
	RunningCompare int
	Engines        []model.EngineInfo
	Score          int
	Policy         string
	PolicyReasons  []string
}

// ComparisonDetail is one stored comparison plus its rows.
type ComparisonDetail struct {
	Comparison model.Comparison
	Engines    []model.ComparisonEngine
	Items      []model.ComparisonItem
}

// Service wires storage, engines, scans and comparisons.
type Service struct {
	Paths    platform.Paths
	Log      *slog.Logger
	DB       *sqlite.Store
	Reg      *registry.Registry
	Scans    *scan.Coordinator
	Comparer *comparison.Service
	Vulns    *vulnerability.Service
	Secrets  *secrets.Manager
	Vault    *secrets.Vault

	mu             sync.Mutex
	installMu      sync.Mutex
	cfg            config.Config
	restartPending bool
	lock           *instance.Lock
	logCloser      io.Closer
	pool           *comparison.Pool
}

// Open prepares directories, takes the single-instance lock, migrates the
// database and starts comparison workers. The caller must Close.
func Open() (*Service, error) {
	paths, err := platform.Resolve()
	if err != nil {
		return nil, err
	}
	if err := paths.Ensure(); err != nil {
		return nil, err
	}
	lock, err := instance.Acquire(paths.LockFile)
	if err != nil {
		return nil, err
	}
	cfg, err := config.Load(paths.ConfigFile)
	if err != nil {
		_ = lock.Release()
		return nil, err
	}
	logger, closer, err := logging.New(logging.Options{
		Dir:         paths.LogsDir,
		MaxSize:     int64(cfg.Logging.MaxSizeMB) * 1024 * 1024,
		MaxArchives: cfg.Logging.MaxArchives,
		MaxAgeDays:  cfg.Logging.MaxAgeDays,
		Compress:    cfg.Logging.Compress,
	})
	if err != nil {
		_ = lock.Release()
		return nil, err
	}
	db, err := sqlite.Open(paths.DatabaseFile)
	if err != nil {
		_ = closer.Close()
		_ = lock.Release()
		return nil, err
	}
	if _, err := db.RecoverInterruptedScans(context.Background(), time.Now()); err != nil {
		_ = db.Close()
		_ = closer.Close()
		_ = lock.Release()
		return nil, err
	}
	requeued, failed, err := db.RecoverComparisons(context.Background(), time.Now())
	if err != nil {
		_ = db.Close()
		_ = closer.Close()
		_ = lock.Release()
		return nil, err
	}
	logger.Info("démarrage", slog.Int("comparisons_requeued", requeued), slog.Int("comparisons_failed", failed))
	if _, err := (&vulnerability.Service{DB: db}).ExpireAccepted(context.Background(), time.Now()); err != nil {
		_ = db.Close()
		_ = closer.Close()
		_ = lock.Release()
		return nil, err
	}

	native, nerr := secrets.OpenNative()
	if nerr != nil {
		logger.Info("gestionnaire de secrets natif indisponible", slog.String("err", nerr.Error()))
		native = nil
	}
	reg := registry.New(cfg)
	vulns := &vulnerability.Service{DB: db}
	cmp := &comparison.Service{DB: db}
	svc := &Service{
		Paths:     paths,
		Log:       logger,
		DB:        db,
		Reg:       reg,
		Comparer:  cmp,
		Vulns:     vulns,
		Secrets:   secrets.New(native, cfg.Secrets.AllowEnvFallback),
		Vault:     openVault(paths.VaultFile, native, logger),
		cfg:       cfg,
		lock:      lock,
		logCloser: closer,
	}
	svc.Scans = &scan.Coordinator{
		DB:                db,
		Engines:           reg,
		Vulns:             vulns,
		Cfg:               cfg,
		Artifacts:         paths.ArtifactsDir,
		Log:               logger,
		EnqueueComparison: svc.enqueueAutomatic,
	}
	svc.pool = &comparison.Pool{
		DB:      db,
		Svc:     cmp,
		Log:     logger,
		Backoff: cfg.Backoff(),
		N:       comparison.WorkerCount(cfg.Comparison.Workers),
	}
	svc.pool.Start()
	return svc, nil
}

// Close stops workers and releases the instance lock.
func (s *Service) Close() {
	if s.pool != nil {
		s.pool.Stop()
	}
	if s.DB != nil {
		_ = s.DB.Close()
	}
	if s.logCloser != nil {
		_ = s.logCloser.Close()
	}
	if s.lock != nil {
		_ = s.lock.Release()
	}
}

// Config returns the configuration currently applied in this process.
func (s *Service) Config() config.Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg
}

// RestartPending reports whether a saved change waits for the next process.
func (s *Service) RestartPending() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.restartPending
}

// UpdateConfig validates, saves, and applies next-scan fields immediately.
// Logging, workers and the secret fallback stay as they were until restart.
func (s *Service) UpdateConfig(next config.Config) error {
	if err := config.Validate(&next); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	restart := next.Comparison.Workers != s.cfg.Comparison.Workers ||
		next.Logging != s.cfg.Logging ||
		next.Secrets != s.cfg.Secrets
	if err := config.Save(s.Paths.ConfigFile, next); err != nil {
		return err
	}
	active := next
	if restart {
		active.Comparison.Workers = s.cfg.Comparison.Workers
		active.Logging = s.cfg.Logging
		active.Secrets = s.cfg.Secrets
		s.restartPending = true
	}
	s.cfg = active
	s.Reg.UpdateConfig(active)
	s.Scans.Cfg = active
	return nil
}

// Dashboard aggregates the home screen.
func (s *Service) Dashboard(ctx context.Context) (Dashboard, error) {
	var d Dashboard
	var err error
	if _, err = s.Vulns.ExpireAccepted(ctx, time.Now()); err != nil {
		return d, err
	}
	d.Scans, err = s.DB.CountScans(ctx)
	if err != nil {
		return d, err
	}
	d.Severities, err = s.DB.SeverityCounts(ctx)
	if err != nil {
		return d, err
	}
	d.VulnByStatus, err = s.DB.VulnStatusCounts(ctx)
	if err != nil {
		return d, err
	}
	d.Recent, err = s.DB.ListScans(ctx, "", 8)
	if err != nil {
		return d, err
	}
	d.PendingCompare, err = s.DB.CountComparisonsByStatus(ctx, model.ComparisonPending)
	if err != nil {
		return d, err
	}
	d.RunningCompare, err = s.DB.CountComparisonsByStatus(ctx, model.ComparisonRunning)
	if err != nil {
		return d, err
	}
	d.Engines = s.Reg.Detect(ctx)
	vulns, err := s.DB.ListVulnerabilities(ctx, "")
	if err != nil {
		return d, err
	}
	d.VulnByStatus, err = s.DB.VulnStatusCounts(ctx)
	if err != nil {
		return d, err
	}
	d.Score = score.FromOpenVulnerabilities(vulns).Value
	limits := s.Config().Policy
	verdict := policy.Evaluate(vulns, policy.Limits{MaxOpenCritical: limits.MaxOpenCritical, MaxOpenHigh: limits.MaxOpenHigh})
	d.Policy = verdict.Status
	d.PolicyReasons = verdict.Reasons
	return d, nil
}

// Engines returns detection results.
func (s *Service) Engines(ctx context.Context) ([]model.EngineInfo, error) {
	return s.Reg.Detect(ctx), nil
}

// Discover inspects a directory without executing it.
func (s *Service) Discover(path string) (model.Discovery, model.GitMeta, error) {
	abs, err := scan.ValidateTarget(path)
	if err != nil {
		return model.Discovery{}, model.GitMeta{}, err
	}
	d, err := discovery.Inspect(abs)
	if err != nil {
		return model.Discovery{}, model.GitMeta{}, err
	}
	return d, discovery.ReadGit(abs), nil
}

// StartScan launches a scan. The channel is closed when it finishes.
func (s *Service) StartScan(ctx context.Context, path string, engines []string) (string, <-chan scan.Event, error) {
	if _, err := s.EnsureEngines(ctx); err != nil {
		s.Log.Info("installation automatique incomplète", slog.String("err", err.Error()))
	}
	s.mu.Lock()
	s.Scans.Cfg = s.cfg
	s.Reg.UpdateConfig(s.cfg)
	s.mu.Unlock()
	return s.Scans.Start(ctx, path, engines)
}

// CancelScan stops a running scan.
func (s *Service) CancelScan(id string) { s.Scans.Cancel(id) }

// Findings lists observations of one scan.
func (s *Service) Findings(ctx context.Context, scanID string) ([]model.Finding, error) {
	return s.DB.ListFindings(ctx, scanID, "", false)
}

// ListScans lists recent scans.
func (s *Service) ListScans(ctx context.Context) ([]sqlite.ScanListItem, error) {
	return s.DB.ListScans(ctx, "", 100)
}

// ScanEngines lists engine rows.
func (s *Service) ScanEngines(ctx context.Context, scanID string) ([]model.ScanEngine, error) {
	return s.DB.ListScanEngines(ctx, scanID)
}

// Comparisons lists stored comparisons for a project. Empty project lists all.
func (s *Service) Comparisons(ctx context.Context, projectID string) ([]model.Comparison, error) {
	return s.DB.ListComparisons(ctx, projectID, 50)
}

// Comparison loads one comparison.
func (s *Service) Comparison(ctx context.Context, id string) (ComparisonDetail, error) {
	c, err := s.DB.GetComparison(ctx, id)
	if err != nil {
		return ComparisonDetail{}, err
	}
	engines, err := s.DB.ListComparisonEngines(ctx, id)
	if err != nil {
		return ComparisonDetail{}, err
	}
	items, err := s.DB.ListComparisonItems(ctx, id)
	if err != nil {
		return ComparisonDetail{}, err
	}
	return ComparisonDetail{Comparison: c, Engines: engines, Items: items}, nil
}

// CompareManual enqueues a new comparison of two scans. It does not replace
// an earlier comparison of the same pair.
func (s *Service) CompareManual(ctx context.Context, baselineID, currentID string) (string, error) {
	if baselineID == "" || currentID == "" || baselineID == currentID {
		return "", fmt.Errorf("choisir deux scans distincts")
	}
	base, err := s.DB.GetScan(ctx, baselineID)
	if err != nil {
		return "", fmt.Errorf("scan de référence introuvable")
	}
	cur, err := s.DB.GetScan(ctx, currentID)
	if err != nil {
		return "", fmt.Errorf("scan courant introuvable")
	}
	if base.ProjectID != cur.ProjectID {
		return "", fmt.Errorf("les deux scans doivent appartenir au même projet")
	}
	id := model.NewID()
	err = s.DB.EnqueueComparison(ctx, model.Comparison{
		ID:               id,
		ProjectID:        cur.ProjectID,
		BaselineScanID:   baselineID,
		CurrentScanID:    currentID,
		Mode:             model.ComparisonManual,
		Status:           model.ComparisonPending,
		AlgorithmVersion: model.AlgorithmVersion,
		MaxAttempts:      3,
		CreatedAt:        time.Now(),
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// Vulnerabilities lists records. projectID may be empty.
func (s *Service) Vulnerabilities(ctx context.Context, projectID string) ([]model.Vulnerability, error) {
	if _, err := s.Vulns.ExpireAccepted(ctx, time.Now()); err != nil {
		return nil, err
	}
	return s.DB.ListVulnerabilities(ctx, projectID)
}

// VulnHistory lists status changes.
func (s *Service) VulnHistory(ctx context.Context, id string) ([]model.VulnHistory, error) {
	return s.DB.VulnHistory(ctx, id)
}

// Transition records a user decision. Absence of a finding never calls this.
func (s *Service) Transition(ctx context.Context, id string, status model.VulnStatus, justification string) error {
	s.mu.Lock()
	days := s.cfg.Policy.AcceptedRiskDays
	s.mu.Unlock()
	if days < 1 {
		days = 90
	}
	return s.Vulns.Transition(ctx, id, status, justification, time.Now(), time.Duration(days)*24*time.Hour)
}

// InstallEngine downloads a checksummed release into the user cache and
// records its absolute path in the configuration.
func (s *Service) InstallEngine(ctx context.Context, name string) (string, error) {
	dir, err := platform.ToolsDir()
	if err != nil {
		return "", err
	}
	path, err := install.Engine(ctx, name, dir)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	switch name {
	case "gitleaks":
		cfg.Engines.Gitleaks.Binary = path
	case "trivy":
		cfg.Engines.Trivy.Binary = path
	case "semgrep":
		cfg.Engines.Semgrep.Binary = path
	case "checkov":
		cfg.Engines.Checkov.Binary = path
	default:
		return "", fmt.Errorf("moteur non installable: %s", name)
	}
	if err := s.UpdateConfig(cfg); err != nil {
		return "", err
	}
	return path, nil
}

// EnsureEngines installs every enabled external engine whose binary is
// missing. An engine that is already present is left untouched. inventory
// is part of the binary. A failure does not cancel the engines that installed.
func (s *Service) EnsureEngines(ctx context.Context) (int, error) {
	s.installMu.Lock()
	defer s.installMu.Unlock()
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	installed := 0
	var failed []string
	for _, name := range []string{"gitleaks", "trivy", "semgrep", "checkov"} {
		ec, ok := cfg.Engine(name)
		if !ok || !ec.Enabled {
			continue
		}
		if binaryReady(ec.Binary) {
			continue
		}
		if _, err := s.InstallEngine(ctx, name); err != nil {
			failed = append(failed, name+": "+err.Error())
			continue
		}
		installed++
	}
	if len(failed) > 0 {
		return installed, fmt.Errorf("installation incomplète: %s", strings.Join(failed, " | "))
	}
	return installed, nil
}

func binaryReady(path string) bool {
	if path == "" {
		return false
	}
	st, err := os.Stat(path)
	if err != nil || st.IsDir() {
		return false
	}
	if runtime.GOOS == "windows" {
		return true
	}
	return st.Mode()&0o111 != 0
}

// InstallAll installs Gitleaks, Trivy, Semgrep and Checkov.
// inventory is already part of the binary.
func (s *Service) InstallAll(ctx context.Context) error {
	var failed []string
	for _, name := range []string{"gitleaks", "trivy", "semgrep", "checkov"} {
		if _, err := s.InstallEngine(ctx, name); err != nil {
			failed = append(failed, name+": "+err.Error())
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("installation incomplète: %s", strings.Join(failed, " | "))
	}
	return nil
}

// SaveSecret stores a value in the application vault. The plaintext is not logged.
func (s *Service) SaveSecret(account, secret string) error {
	if s.Vault == nil {
		return secrets.ErrUnavailable
	}
	return s.Vault.Put(account, secret)
}

// LoadSecret reads a value from the application vault.
func (s *Service) LoadSecret(account string) (string, error) {
	if s.Vault == nil {
		return "", secrets.ErrUnavailable
	}
	return s.Vault.Get(account)
}

func openVault(path string, native secrets.Store, logger *slog.Logger) *secrets.Vault {
	if native == nil {
		logger.Info("coffre indisponible", slog.String("err", "gestionnaire natif absent"))
		return nil
	}
	v, err := secrets.OpenVault(context.Background(), path, native)
	if err != nil {
		logger.Info("coffre indisponible", slog.String("err", err.Error()))
		return nil
	}
	return v
}

// Export writes a report and returns the file path.
func (s *Service) Export(ctx context.Context, scanID, format string) (string, error) {
	findings, err := s.DB.ListFindings(ctx, scanID, "", false)
	if err != nil {
		return "", err
	}
	switch format {
	case "json":
		return report.WriteJSON(s.Paths.ReportsDir, scanID, findings)
	case "sarif":
		return report.WriteSARIF(s.Paths.ReportsDir, scanID, findings)
	case "html":
		return report.WriteHTML(s.Paths.ReportsDir, scanID, findings)
	default:
		return "", fmt.Errorf("format inconnu")
	}
}

func (s *Service) enqueueAutomatic(ctx context.Context, projectID, scanID string) error {
	ok, err := s.DB.HasPriorReliable(ctx, projectID, scanID)
	if err != nil || !ok {
		return err
	}
	return s.DB.EnqueueComparison(ctx, model.Comparison{
		ID:               model.NewID(),
		ProjectID:        projectID,
		CurrentScanID:    scanID,
		Mode:             model.ComparisonAutomatic,
		Status:           model.ComparisonPending,
		AlgorithmVersion: model.AlgorithmVersion,
		MaxAttempts:      3,
		CreatedAt:        time.Now(),
	})
}

// ProjectName is the directory base, used by the new-scan screen.
func ProjectName(path string) string { return filepath.Base(path) }
