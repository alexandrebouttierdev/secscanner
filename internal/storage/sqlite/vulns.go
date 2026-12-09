package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/alexandrebouttierdev/secscanner/internal/model"
)

// FindVulnerability looks up the logical identity (project, engine, fingerprint).
func (s *Store) FindVulnerability(ctx context.Context, projectID, engineName, fingerprint string) (model.Vulnerability, bool, error) {
	row := s.db.QueryRowContext(ctx, vulnSelect+` WHERE project_id = ? AND engine_name = ? AND fingerprint = ?`, projectID, engineName, fingerprint)
	v, err := scanVuln(row)
	if errors.Is(err, sql.ErrNoRows) {
		return model.Vulnerability{}, false, nil
	}
	if err != nil {
		return model.Vulnerability{}, false, err
	}
	return v, true, nil
}

// GetVulnerability loads by id.
func (s *Store) GetVulnerability(ctx context.Context, id string) (model.Vulnerability, error) {
	return scanVuln(s.db.QueryRowContext(ctx, vulnSelect+` WHERE id = ?`, id))
}

const vulnSelect = `
SELECT id, project_id, engine_name, fingerprint, status, justification, assignee,
	first_seen_at, last_seen_at, resolved_at, expires_at, title, severity, file_path
FROM vulnerability_records`

func scanVuln(row scanner) (model.Vulnerability, error) {
	var v model.Vulnerability
	var status, first, last string
	var resolved, expires, sev sql.NullString
	err := row.Scan(&v.ID, &v.ProjectID, &v.EngineName, &v.Fingerprint, &status, &v.Justification, &v.Assignee,
		&first, &last, &resolved, &expires, &v.Title, &sev, &v.FilePath)
	if err != nil {
		return v, err
	}
	v.Status = model.VulnStatus(status)
	v.FirstSeenAt, _ = model.ParseTime(first)
	v.LastSeenAt, _ = model.ParseTime(last)
	v.ResolvedAt = parseTime(resolved)
	v.ExpiresAt = parseTime(expires)
	if sev.Valid {
		v.Severity = model.Severity(sev.String)
	} else {
		v.Severity = model.SeverityUnknown
	}
	return v, nil
}

// InsertVulnerability creates a record and its first history row.
func (s *Store) InsertVulnerability(ctx context.Context, v model.Vulnerability, actor model.Actor, justification string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := insertVulnTx(ctx, tx, v); err != nil {
		return err
	}
	if err := insertHistoryTx(ctx, tx, model.VulnHistory{
		ID:              model.NewID(),
		VulnerabilityID: v.ID,
		OldStatus:       "",
		NewStatus:       v.Status,
		Justification:   justification,
		Actor:           actor,
		CreatedAt:       v.FirstSeenAt,
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func insertVulnTx(ctx context.Context, tx *sql.Tx, v model.Vulnerability) error {
	var sev any
	if v.Severity.IsBusiness() {
		sev = string(v.Severity)
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO vulnerability_records(
			id, project_id, engine_name, fingerprint, status, justification, assignee,
			first_seen_at, last_seen_at, resolved_at, expires_at, title, severity, file_path)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		v.ID, v.ProjectID, v.EngineName, v.Fingerprint, string(v.Status), v.Justification, v.Assignee,
		model.FormatTime(v.FirstSeenAt), model.FormatTime(v.LastSeenAt), nullTime(v.ResolvedAt), nullTime(v.ExpiresAt),
		v.Title, sev, v.FilePath)
	return err
}

// UpdateVulnerability applies a status change and appends history.
func (s *Store) UpdateVulnerability(ctx context.Context, v model.Vulnerability, old model.VulnStatus, actor model.Actor, justification string, at time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var sev any
	if v.Severity.IsBusiness() {
		sev = string(v.Severity)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE vulnerability_records
		SET status = ?, justification = ?, assignee = ?, last_seen_at = ?, resolved_at = ?, expires_at = ?, title = ?, severity = ?, file_path = ?
		WHERE id = ?`,
		string(v.Status), v.Justification, v.Assignee, model.FormatTime(v.LastSeenAt), nullTime(v.ResolvedAt), nullTime(v.ExpiresAt),
		v.Title, sev, v.FilePath, v.ID); err != nil {
		return err
	}
	if old != v.Status {
		if err := insertHistoryTx(ctx, tx, model.VulnHistory{
			ID:              model.NewID(),
			VulnerabilityID: v.ID,
			OldStatus:       string(old),
			NewStatus:       v.Status,
			Justification:   justification,
			Actor:           actor,
			CreatedAt:       at,
		}); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func insertHistoryTx(ctx context.Context, tx *sql.Tx, h model.VulnHistory) error {
	var old any
	if h.OldStatus != "" {
		old = h.OldStatus
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO vulnerability_history(id, vulnerability_id, old_status, new_status, justification, actor, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		h.ID, h.VulnerabilityID, old, string(h.NewStatus), h.Justification, string(h.Actor), model.FormatTime(h.CreatedAt))
	return err
}

// LinkFinding associates an observation with a vulnerability. Duplicates are ignored.
func (s *Store) LinkFinding(ctx context.Context, vulnerabilityID, findingID string) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO vulnerability_findings(vulnerability_id, finding_id) VALUES (?, ?)
		ON CONFLICT(vulnerability_id, finding_id) DO NOTHING`, vulnerabilityID, findingID)
	return err
}

// ListVulnerabilities lists records of a project.
func (s *Store) ListVulnerabilities(ctx context.Context, projectID string) ([]model.Vulnerability, error) {
	q := vulnSelect
	var args []any
	if projectID != "" {
		q += ` WHERE project_id = ?`
		args = append(args, projectID)
	}
	q += ` ORDER BY last_seen_at DESC`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Vulnerability
	for rows.Next() {
		v, err := scanVuln(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// VulnHistory returns transitions, oldest first.
func (s *Store) VulnHistory(ctx context.Context, vulnerabilityID string) ([]model.VulnHistory, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, vulnerability_id, old_status, new_status, justification, actor, created_at
		FROM vulnerability_history WHERE vulnerability_id = ? ORDER BY created_at`, vulnerabilityID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.VulnHistory
	for rows.Next() {
		var h model.VulnHistory
		var old sql.NullString
		var created string
		if err := rows.Scan(&h.ID, &h.VulnerabilityID, &old, &h.NewStatus, &h.Justification, &h.Actor, &created); err != nil {
			return nil, err
		}
		if old.Valid {
			h.OldStatus = old.String
		}
		h.CreatedAt, _ = model.ParseTime(created)
		out = append(out, h)
	}
	return out, rows.Err()
}

// VulnStatusCounts groups current statuses.
func (s *Store) VulnStatusCounts(ctx context.Context) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT status, COUNT(*) FROM vulnerability_records GROUP BY status`)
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

// TouchVulnerability updates last seen and display fields without a status change.
func (s *Store) TouchVulnerability(ctx context.Context, v model.Vulnerability) error {
	var sev any
	if v.Severity.IsBusiness() {
		sev = string(v.Severity)
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE vulnerability_records SET last_seen_at = ?, title = ?, severity = ?, file_path = ? WHERE id = ?`,
		model.FormatTime(v.LastSeenAt), v.Title, sev, v.FilePath, v.ID)
	if err != nil {
		return fmt.Errorf("vulnérabilité: %w", err)
	}
	return nil
}
