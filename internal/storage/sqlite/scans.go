package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/alexandrebouttierdev/secscanner/internal/model"
)

// UpsertProject returns the project for an absolute root path.
func (s *Store) UpsertProject(ctx context.Context, name, root string) (model.Project, error) {
	now := model.FormatTime(time.Now())
	id := model.NewID()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO projects(id, name, root_path, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(root_path) DO UPDATE SET updated_at = excluded.updated_at, name = excluded.name`,
		id, name, root, now, now)
	if err != nil {
		return model.Project{}, fmt.Errorf("projet: %w", err)
	}
	return s.ProjectByRoot(ctx, root)
}

// ProjectByRoot loads a project.
func (s *Store) ProjectByRoot(ctx context.Context, root string) (model.Project, error) {
	var p model.Project
	var created, updated string
	err := s.db.QueryRowContext(ctx, `SELECT id, name, root_path, created_at, updated_at FROM projects WHERE root_path = ?`, root).
		Scan(&p.ID, &p.Name, &p.RootPath, &created, &updated)
	if err != nil {
		return model.Project{}, err
	}
	p.CreatedAt, _ = model.ParseTime(created)
	p.UpdatedAt, _ = model.ParseTime(updated)
	return p, nil
}

// ProjectByID loads a project.
func (s *Store) ProjectByID(ctx context.Context, id string) (model.Project, error) {
	var p model.Project
	var created, updated string
	err := s.db.QueryRowContext(ctx, `SELECT id, name, root_path, created_at, updated_at FROM projects WHERE id = ?`, id).
		Scan(&p.ID, &p.Name, &p.RootPath, &created, &updated)
	if err != nil {
		return model.Project{}, err
	}
	p.CreatedAt, _ = model.ParseTime(created)
	p.UpdatedAt, _ = model.ParseTime(updated)
	return p, nil
}

// InsertScan creates a running scan.
func (s *Store) InsertScan(ctx context.Context, sc model.Scan) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO scans(id, project_id, target_path, status, started_at, finished_at, created_at, error_message, config_snapshot, partial)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sc.ID, sc.ProjectID, sc.TargetPath, string(sc.Status), nullTime(sc.StartedAt), nullTime(sc.FinishedAt),
		model.FormatTime(sc.CreatedAt), sc.ErrorMessage, string(sc.ConfigSnapshot), boolInt(sc.Partial))
	if err != nil {
		return fmt.Errorf("scan: %w", err)
	}
	return nil
}

// FinishScan sets the terminal status.
func (s *Store) FinishScan(ctx context.Context, id string, status model.RunStatus, partial bool, message string, finished time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE scans SET status = ?, partial = ?, error_message = ?, finished_at = ? WHERE id = ?`,
		string(status), boolInt(partial), message, model.FormatTime(finished), id)
	return err
}

// InsertScanEngine inserts one engine row.
func (s *Store) InsertScanEngine(ctx context.Context, e model.ScanEngine) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO scan_engines(id, scan_id, engine_name, status, version, started_at, finished_at, error_code, error_message, findings_count, warnings, reliable)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ID, e.ScanID, e.EngineName, string(e.Status), e.Version, nullTime(e.StartedAt), nullTime(e.FinishedAt),
		e.ErrorCode, e.ErrorMessage, e.FindingsCount, encodeStrings(e.Warnings), boolInt(e.Reliable))
	return err
}

// UpdateScanEngine replaces the mutable columns of an engine row.
func (s *Store) UpdateScanEngine(ctx context.Context, e model.ScanEngine) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE scan_engines
		SET status = ?, version = ?, started_at = ?, finished_at = ?, error_code = ?, error_message = ?, findings_count = ?, warnings = ?, reliable = ?
		WHERE id = ?`,
		string(e.Status), e.Version, nullTime(e.StartedAt), nullTime(e.FinishedAt), e.ErrorCode, e.ErrorMessage,
		e.FindingsCount, encodeStrings(e.Warnings), boolInt(e.Reliable), e.ID)
	return err
}

// InsertFindings stores observations. Empty fingerprints are allowed together.
func (s *Store) InsertFindings(ctx context.Context, findings []model.Finding) error {
	if len(findings) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, f := range findings {
		meta, err := f.MetadataJSON()
		if err != nil {
			return err
		}
		refs, err := f.ReferencesJSON()
		if err != nil {
			return err
		}
		var sev any
		if f.SeverityQuality == model.QualityMapped && f.Severity.IsBusiness() {
			sev = string(f.Severity)
		}
		if f.ID == "" {
			f.ID = model.NewID()
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO findings(id, scan_id, engine_name, rule_id, category, severity, severity_quality, title, description, file_path, start_line, end_line, fingerprint, matchable, references_json, metadata_json, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			f.ID, f.ScanID, f.EngineName, f.RuleID, f.Category, sev, string(f.SeverityQuality), f.Title, f.Description,
			f.FilePath, f.StartLine, f.EndLine, f.Fingerprint, boolInt(f.Matchable), string(refs), string(meta), model.FormatTime(f.CreatedAt))
		if err != nil {
			return fmt.Errorf("finding: %w", err)
		}
	}
	return tx.Commit()
}

// InsertArtifact records a sanitized file.
func (s *Store) InsertArtifact(ctx context.Context, a model.Artifact) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO engine_artifacts(id, scan_engine_id, relative_path, sha256, size_bytes, sanitized, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		a.ID, a.ScanEngineID, a.RelativePath, a.SHA256, a.SizeBytes, boolInt(a.Sanitized), model.FormatTime(a.CreatedAt))
	return err
}

// InsertMetadata stores discovery and git context.
func (s *Store) InsertMetadata(ctx context.Context, m model.ScanMetadata) error {
	body, err := json.Marshal(m.Discovery)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO scan_metadata(scan_id, discovery_json, git_branch, git_commit) VALUES (?, ?, ?, ?)`,
		m.ScanID, string(body), m.Git.Branch, m.Git.Commit)
	return err
}

// GetScan loads one scan.
func (s *Store) GetScan(ctx context.Context, id string) (model.Scan, error) {
	rows, err := s.db.QueryContext(ctx, scanSelect+` WHERE s.id = ?`, id)
	if err != nil {
		return model.Scan{}, err
	}
	defer rows.Close()
	list, err := scanRows(rows)
	if err != nil {
		return model.Scan{}, err
	}
	if len(list) == 0 {
		return model.Scan{}, sql.ErrNoRows
	}
	return list[0].Scan, nil
}

// ScanListItem is a scan plus its project name.
type ScanListItem struct {
	Scan        model.Scan
	ProjectName string
}

const scanSelect = `
SELECT s.id, s.project_id, s.target_path, s.status, s.started_at, s.finished_at, s.created_at, s.error_message, s.config_snapshot, s.partial, p.name
FROM scans s JOIN projects p ON p.id = s.project_id`

// ListScans returns the most recent scans, optionally limited to one project.
func (s *Store) ListScans(ctx context.Context, projectID string, limit int) ([]ScanListItem, error) {
	if limit <= 0 {
		limit = 50
	}
	var (
		rows *sql.Rows
		err  error
	)
	if projectID == "" {
		rows, err = s.db.QueryContext(ctx, scanSelect+` ORDER BY s.created_at DESC LIMIT ?`, limit)
	} else {
		rows, err = s.db.QueryContext(ctx, scanSelect+` WHERE s.project_id = ? ORDER BY s.created_at DESC LIMIT ?`, projectID, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanRows(rows)
}

func scanRows(rows *sql.Rows) ([]ScanListItem, error) {
	var out []ScanListItem
	for rows.Next() {
		var item ScanListItem
		var status, created, snapshot string
		var started, finished sql.NullString
		var partial int
		if err := rows.Scan(&item.Scan.ID, &item.Scan.ProjectID, &item.Scan.TargetPath, &status, &started, &finished, &created, &item.Scan.ErrorMessage, &snapshot, &partial, &item.ProjectName); err != nil {
			return nil, err
		}
		item.Scan.Status = model.RunStatus(status)
		item.Scan.StartedAt = parseTime(started)
		item.Scan.FinishedAt = parseTime(finished)
		item.Scan.CreatedAt, _ = model.ParseTime(created)
		item.Scan.ConfigSnapshot = json.RawMessage(snapshot)
		item.Scan.Partial = partial == 1
		out = append(out, item)
	}
	return out, rows.Err()
}

// ListScanEngines returns engines of a scan.
func (s *Store) ListScanEngines(ctx context.Context, scanID string) ([]model.ScanEngine, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, scan_id, engine_name, status, version, started_at, finished_at, error_code, error_message, findings_count, warnings, reliable
		FROM scan_engines WHERE scan_id = ? ORDER BY engine_name`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.ScanEngine
	for rows.Next() {
		e, err := scanEngine(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

type scanner interface {
	Scan(dest ...any) error
}

func scanEngine(rows scanner) (model.ScanEngine, error) {
	var e model.ScanEngine
	var status, warnings string
	var started, finished sql.NullString
	var reliable int
	err := rows.Scan(&e.ID, &e.ScanID, &e.EngineName, &status, &e.Version, &started, &finished, &e.ErrorCode, &e.ErrorMessage, &e.FindingsCount, &warnings, &reliable)
	if err != nil {
		return e, err
	}
	e.Status = model.RunStatus(status)
	e.StartedAt = parseTime(started)
	e.FinishedAt = parseTime(finished)
	e.Warnings = decodeStrings(warnings)
	e.Reliable = reliable == 1
	return e, nil
}

// ListFindings returns findings of a scan. engine filters when non-empty.
// matchableOnly restricts to comparable observations.
func (s *Store) ListFindings(ctx context.Context, scanID, engineName string, matchableOnly bool) ([]model.Finding, error) {
	q := `SELECT id, scan_id, engine_name, rule_id, category, severity, severity_quality, title, description, file_path, start_line, end_line, fingerprint, matchable, references_json, metadata_json, created_at FROM findings WHERE scan_id = ?`
	args := []any{scanID}
	if engineName != "" {
		q += ` AND engine_name = ?`
		args = append(args, engineName)
	}
	if matchableOnly {
		q += ` AND matchable = 1 AND fingerprint <> ''`
	}
	q += ` ORDER BY severity DESC, file_path, title`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Finding
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func scanFinding(rows scanner) (model.Finding, error) {
	var f model.Finding
	var sev sql.NullString
	var quality, refs, meta, created string
	var matchable int
	err := rows.Scan(&f.ID, &f.ScanID, &f.EngineName, &f.RuleID, &f.Category, &sev, &quality, &f.Title, &f.Description, &f.FilePath, &f.StartLine, &f.EndLine, &f.Fingerprint, &matchable, &refs, &meta, &created)
	if err != nil {
		return f, err
	}
	if sev.Valid {
		f.Severity = model.Severity(sev.String)
	} else {
		f.Severity = model.SeverityUnknown
	}
	f.SeverityQuality = model.SeverityQuality(quality)
	f.Matchable = matchable == 1
	_ = json.Unmarshal([]byte(refs), &f.References)
	_ = json.Unmarshal([]byte(meta), &f.Metadata)
	f.CreatedAt, _ = model.ParseTime(created)
	return f, nil
}

// GetMetadata loads scan context.
func (s *Store) GetMetadata(ctx context.Context, scanID string) (model.ScanMetadata, error) {
	var m model.ScanMetadata
	var body string
	err := s.db.QueryRowContext(ctx, `SELECT scan_id, discovery_json, git_branch, git_commit FROM scan_metadata WHERE scan_id = ?`, scanID).
		Scan(&m.ScanID, &body, &m.Git.Branch, &m.Git.Commit)
	if err != nil {
		return m, err
	}
	_ = json.Unmarshal([]byte(body), &m.Discovery)
	return m, nil
}

// HasPriorReliable reports whether any earlier engine result can serve as a baseline.
func (s *Store) HasPriorReliable(ctx context.Context, projectID, scanID string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM scan_engines se
		JOIN scans s ON s.id = se.scan_id
		WHERE s.project_id = ? AND s.id <> ? AND se.reliable = 1 AND se.status = 'completed'
		  AND s.status IN ('completed', 'completed_with_warnings')`, projectID, scanID).Scan(&n)
	return n > 0, err
}

// Baseline is the reference chosen for one engine.
type Baseline struct {
	ScanID     string
	EngineID   string
	Version    string
	TargetPath string
	Branch     string
	FinishedAt time.Time
}

// LatestBaseline returns the newest reliable result of engine before the current scan.
func (s *Store) LatestBaseline(ctx context.Context, projectID, engineName, currentScanID string, before time.Time) (Baseline, bool, error) {
	var b Baseline
	var finished string
	err := s.db.QueryRowContext(ctx, `
		SELECT s.id, se.id, se.version, s.target_path, COALESCE(sm.git_branch, ''), s.finished_at
		FROM scan_engines se
		JOIN scans s ON s.id = se.scan_id
		LEFT JOIN scan_metadata sm ON sm.scan_id = s.id
		WHERE s.project_id = ?
		  AND se.engine_name = ?
		  AND se.status = 'completed' AND se.reliable = 1
		  AND s.status IN ('completed', 'completed_with_warnings')
		  AND s.id <> ?
		  AND s.finished_at < ?
		ORDER BY s.finished_at DESC
		LIMIT 1`, projectID, engineName, currentScanID, model.FormatTime(before)).
		Scan(&b.ScanID, &b.EngineID, &b.Version, &b.TargetPath, &b.Branch, &finished)
	if errors.Is(err, sql.ErrNoRows) {
		return Baseline{}, false, nil
	}
	if err != nil {
		return Baseline{}, false, err
	}
	b.FinishedAt, _ = model.ParseTime(finished)
	return b, true, nil
}

// FingerprintSeenBefore reports whether a reliable observation exists strictly before t.
func (s *Store) FingerprintSeenBefore(ctx context.Context, projectID, engineName, fingerprint string, before time.Time) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM findings f
		JOIN scans s ON s.id = f.scan_id
		JOIN scan_engines se ON se.scan_id = s.id AND se.engine_name = f.engine_name
		WHERE s.project_id = ? AND f.engine_name = ? AND f.fingerprint = ?
		  AND se.reliable = 1 AND se.status = 'completed'
		  AND s.finished_at < ?`, projectID, engineName, fingerprint, model.FormatTime(before)).Scan(&n)
	return n > 0, err
}

// RecoverInterruptedScans closes scans left running by a crash.
// Finished engines are kept. The scan becomes completed_with_warnings when
// at least one engine completed, otherwise failed. No comparison is enqueued.
func (s *Store) RecoverInterruptedScans(ctx context.Context, now time.Time) (int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM scans WHERE status = 'running'`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return 0, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, id := range ids {
		if _, err := s.db.ExecContext(ctx, `
			UPDATE scan_engines
			SET status = 'failed', error_code = 'interrupted', error_message = 'analyse interrompue', reliable = 0, finished_at = COALESCE(finished_at, ?)
			WHERE scan_id = ? AND status IN ('running', 'pending')`, model.FormatTime(now), id); err != nil {
			return 0, err
		}
		engines, err := s.ListScanEngines(ctx, id)
		if err != nil {
			return 0, err
		}
		statuses := make([]model.RunStatus, len(engines))
		for i, e := range engines {
			statuses[i] = e.Status
		}
		status := model.AggregateScanStatus(statuses, false)
		msg := "analyse interrompue par un arrêt inattendu"
		partial := true
		if status == model.RunCompleted {
			status = model.RunCompletedWithWarnings
		}
		if err := s.FinishScan(ctx, id, status, partial, msg, now); err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}

// SeverityCounts groups findings by business severity.
func (s *Store) SeverityCounts(ctx context.Context) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT COALESCE(severity, 'unknown'), COUNT(*) FROM findings GROUP BY severity`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			return nil, err
		}
		out[k] = n
	}
	return out, rows.Err()
}

// CountScans returns the number of scans.
func (s *Store) CountScans(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM scans`).Scan(&n)
	return n, err
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}
