package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/alexandrebouttierdev/secscanner/internal/model"
)

// EnqueueComparison inserts a new comparison. Repeating a pair creates
// another row; previous comparisons are never overwritten.
func (s *Store) EnqueueComparison(ctx context.Context, c model.Comparison) error {
	if c.ID == "" {
		c.ID = model.NewID()
	}
	if c.MaxAttempts == 0 {
		c.MaxAttempts = 3
	}
	if c.AlgorithmVersion == "" {
		c.AlgorithmVersion = model.AlgorithmVersion
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now()
	}
	var baseline any
	if c.BaselineScanID != "" {
		baseline = c.BaselineScanID
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO scan_comparisons(
			id, project_id, baseline_scan_id, current_scan_id, comparison_mode, status, algorithm_version,
			warnings, attempt_count, max_attempts, last_attempt_at, next_retry_at, error_code, error_message,
			count_new, count_persisting, count_not_observed, count_reappeared, created_at, started_at, finished_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, c.ProjectID, baseline, c.CurrentScanID, string(c.Mode), string(c.Status), c.AlgorithmVersion,
		encodeStrings(c.Warnings), c.AttemptCount, c.MaxAttempts, nullTime(c.LastAttemptAt), nullTime(c.NextRetryAt),
		c.ErrorCode, c.ErrorMessage, c.CountNew, c.CountPersisting, c.CountNotObserved, c.CountReappeared,
		model.FormatTime(c.CreatedAt), nullTime(c.StartedAt), nullTime(c.FinishedAt))
	if err != nil {
		return fmt.Errorf("comparaison: %w", err)
	}
	return nil
}

// Claim moves the oldest due pending comparison to running and increments
// the attempt counter. The transition is the only thing the transaction holds.
func (s *Store) Claim(ctx context.Context, now time.Time) (model.Comparison, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return model.Comparison{}, false, err
	}
	defer func() { _ = tx.Rollback() }()
	var id string
	err = tx.QueryRowContext(ctx, `
		SELECT id FROM scan_comparisons
		WHERE status = 'pending' AND (next_retry_at IS NULL OR next_retry_at <= ?)
		ORDER BY created_at
		LIMIT 1`, model.FormatTime(now)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return model.Comparison{}, false, nil
	}
	if err != nil {
		return model.Comparison{}, false, err
	}
	res, err := tx.ExecContext(ctx, `
		UPDATE scan_comparisons
		SET status = 'running', started_at = ?, last_attempt_at = ?, attempt_count = attempt_count + 1
		WHERE id = ? AND status = 'pending'`, model.FormatTime(now), model.FormatTime(now), id)
	if err != nil {
		return model.Comparison{}, false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return model.Comparison{}, false, err
	}
	if n != 1 {
		return model.Comparison{}, false, nil
	}
	if err := tx.Commit(); err != nil {
		return model.Comparison{}, false, err
	}
	c, err := s.GetComparison(ctx, id)
	if err != nil {
		return model.Comparison{}, false, err
	}
	return c, true, nil
}

// GetComparison loads one comparison.
func (s *Store) GetComparison(ctx context.Context, id string) (model.Comparison, error) {
	row := s.db.QueryRowContext(ctx, comparisonSelect+` WHERE id = ?`, id)
	return scanComparison(row)
}

const comparisonSelect = `
SELECT id, project_id, baseline_scan_id, current_scan_id, comparison_mode, status, algorithm_version,
	warnings, attempt_count, max_attempts, last_attempt_at, next_retry_at, error_code, error_message,
	count_new, count_persisting, count_not_observed, count_reappeared, created_at, started_at, finished_at
FROM scan_comparisons`

func scanComparison(row scanner) (model.Comparison, error) {
	var c model.Comparison
	var baseline sql.NullString
	var mode, status, warnings, created string
	var last, next, started, finished sql.NullString
	err := row.Scan(&c.ID, &c.ProjectID, &baseline, &c.CurrentScanID, &mode, &status, &c.AlgorithmVersion,
		&warnings, &c.AttemptCount, &c.MaxAttempts, &last, &next, &c.ErrorCode, &c.ErrorMessage,
		&c.CountNew, &c.CountPersisting, &c.CountNotObserved, &c.CountReappeared, &created, &started, &finished)
	if err != nil {
		return c, err
	}
	if baseline.Valid {
		c.BaselineScanID = baseline.String
	}
	c.Mode = model.ComparisonMode(mode)
	c.Status = model.ComparisonStatus(status)
	c.Warnings = decodeStrings(warnings)
	c.LastAttemptAt = parseTime(last)
	c.NextRetryAt = parseTime(next)
	c.CreatedAt, _ = model.ParseTime(created)
	c.StartedAt = parseTime(started)
	c.FinishedAt = parseTime(finished)
	return c, nil
}

// ListComparisons lists comparisons of a project, newest first.
func (s *Store) ListComparisons(ctx context.Context, projectID string, limit int) ([]model.Comparison, error) {
	if limit <= 0 {
		limit = 50
	}
	q := comparisonSelect
	args := []any{}
	if projectID != "" {
		q += ` WHERE project_id = ?`
		args = append(args, projectID)
	}
	q += ` ORDER BY created_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Comparison
	for rows.Next() {
		c, err := scanComparison(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CountComparisonsByStatus counts pending and running tasks.
func (s *Store) CountComparisonsByStatus(ctx context.Context, status model.ComparisonStatus) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM scan_comparisons WHERE status = ?`, string(status)).Scan(&n)
	return n, err
}

// CompleteComparison persists engine verdicts, items and the final status
// in one transaction. The calculation itself must already be finished.
func (s *Store) CompleteComparison(ctx context.Context, c model.Comparison, engines []model.ComparisonEngine, items []model.ComparisonItem) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, e := range engines {
		if e.ID == "" {
			e.ID = model.NewID()
		}
		var base, cur any
		if e.BaselineScanEngineID != "" {
			base = e.BaselineScanEngineID
		}
		if e.CurrentScanEngineID != "" {
			cur = e.CurrentScanEngineID
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO scan_comparison_engines(
				id, comparison_id, engine_name, baseline_scan_engine_id, current_scan_engine_id,
				comparability_status, baseline_version, current_version, warnings,
				count_new, count_persisting, count_not_observed, count_reappeared)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			e.ID, c.ID, e.EngineName, base, cur, string(e.Comparability), e.BaselineVersion, e.CurrentVersion,
			encodeStrings(e.Warnings), e.CountNew, e.CountPersisting, e.CountNotObserved, e.CountReappeared); err != nil {
			return fmt.Errorf("comparaison moteur: %w", err)
		}
	}
	now := model.FormatTime(time.Now())
	for _, it := range items {
		if it.ID == "" {
			it.ID = model.NewID()
		}
		var prev, cur any
		if it.PreviousFindingID != "" {
			prev = it.PreviousFindingID
		}
		if it.CurrentFindingID != "" {
			cur = it.CurrentFindingID
		}
		var prevSev, curSev any
		if it.PreviousSeverity != "" {
			prevSev = it.PreviousSeverity
		}
		if it.CurrentSeverity != "" {
			curSev = it.CurrentSeverity
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO scan_comparison_items(
				id, comparison_id, engine_name, fingerprint, previous_finding_id, current_finding_id,
				presence_status, change_flags, previous_severity, current_severity, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			it.ID, c.ID, it.EngineName, it.Fingerprint, prev, cur, string(it.Presence), encodeStrings(it.ChangeFlags),
			prevSev, curSev, now); err != nil {
			return fmt.Errorf("item de comparaison: %w", err)
		}
	}
	var baseline any
	if c.BaselineScanID != "" {
		baseline = c.BaselineScanID
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE scan_comparisons
		SET status = ?, warnings = ?, count_new = ?, count_persisting = ?, count_not_observed = ?, count_reappeared = ?,
			finished_at = ?, error_code = '', error_message = '', baseline_scan_id = COALESCE(?, baseline_scan_id)
		WHERE id = ?`,
		string(c.Status), encodeStrings(c.Warnings), c.CountNew, c.CountPersisting, c.CountNotObserved, c.CountReappeared,
		model.FormatTime(c.FinishedAt), baseline, c.ID); err != nil {
		return err
	}
	return tx.Commit()
}

// RetryOrFail reschedules a temporary error or marks a definitive failure.
// attempt is the value already stored (incremented at claim). Backoff[i] is
// the delay before attempt i+1; the initial attempt used no stored delay.
func (s *Store) RetryOrFail(ctx context.Context, id string, attempt, max int, temporary bool, code, message string, backoff []time.Duration, now time.Time) error {
	if temporary && attempt < max {
		idx := attempt // delay before the next attempt: backoff[1] after attempt 1 when slice is 0s,5s,15s
		if idx >= len(backoff) {
			idx = len(backoff) - 1
		}
		if idx < 0 {
			idx = 0
		}
		next := now.Add(backoff[idx])
		_, err := s.db.ExecContext(ctx, `
			UPDATE scan_comparisons
			SET status = 'pending', next_retry_at = ?, error_code = ?, error_message = ?, started_at = NULL
			WHERE id = ?`, model.FormatTime(next), code, message, id)
		return err
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE scan_comparisons
		SET status = 'failed', error_code = ?, error_message = ?, finished_at = ?, next_retry_at = NULL
		WHERE id = ?`, code, message, model.FormatTime(now), id)
	return err
}

// MarkNotComparable finishes a comparison that has no business conclusion
// without counting it as a failure.
func (s *Store) MarkNotComparable(ctx context.Context, c model.Comparison, engines []model.ComparisonEngine) error {
	c.Status = model.ComparisonNotComparable
	if c.FinishedAt.IsZero() {
		c.FinishedAt = time.Now()
	}
	return s.CompleteComparison(ctx, c, engines, nil)
}

// ListComparisonEngines returns per-engine verdicts.
func (s *Store) ListComparisonEngines(ctx context.Context, comparisonID string) ([]model.ComparisonEngine, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, comparison_id, engine_name, baseline_scan_engine_id, current_scan_engine_id,
			comparability_status, baseline_version, current_version, warnings,
			count_new, count_persisting, count_not_observed, count_reappeared
		FROM scan_comparison_engines WHERE comparison_id = ? ORDER BY engine_name`, comparisonID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.ComparisonEngine
	for rows.Next() {
		var e model.ComparisonEngine
		var base, cur sql.NullString
		var comp, warnings string
		if err := rows.Scan(&e.ID, &e.ComparisonID, &e.EngineName, &base, &cur, &comp, &e.BaselineVersion, &e.CurrentVersion, &warnings, &e.CountNew, &e.CountPersisting, &e.CountNotObserved, &e.CountReappeared); err != nil {
			return nil, err
		}
		if base.Valid {
			e.BaselineScanEngineID = base.String
		}
		if cur.Valid {
			e.CurrentScanEngineID = cur.String
		}
		e.Comparability = model.Comparability(comp)
		e.Warnings = decodeStrings(warnings)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ListComparisonItems returns detailed presence rows.
func (s *Store) ListComparisonItems(ctx context.Context, comparisonID string) ([]model.ComparisonItem, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, comparison_id, engine_name, fingerprint, previous_finding_id, current_finding_id,
			presence_status, change_flags, previous_severity, current_severity, created_at
		FROM scan_comparison_items WHERE comparison_id = ? ORDER BY engine_name, presence_status`, comparisonID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.ComparisonItem
	for rows.Next() {
		var it model.ComparisonItem
		var prev, cur, prevSev, curSev sql.NullString
		var presence, flags, created string
		if err := rows.Scan(&it.ID, &it.ComparisonID, &it.EngineName, &it.Fingerprint, &prev, &cur, &presence, &flags, &prevSev, &curSev, &created); err != nil {
			return nil, err
		}
		if prev.Valid {
			it.PreviousFindingID = prev.String
		}
		if cur.Valid {
			it.CurrentFindingID = cur.String
		}
		if prevSev.Valid {
			it.PreviousSeverity = prevSev.String
		}
		if curSev.Valid {
			it.CurrentSeverity = curSev.String
		}
		it.Presence = model.Presence(presence)
		it.ChangeFlags = decodeStrings(flags)
		it.CreatedAt, _ = model.ParseTime(created)
		out = append(out, it)
	}
	return out, rows.Err()
}

// RecoverComparisons returns crashed running tasks to the queue.
// The attempt counter is kept. A task that already used its attempts is failed.
func (s *Store) RecoverComparisons(ctx context.Context, now time.Time) (requeued, failed int, err error) {
	res, err := s.db.ExecContext(ctx, `
		UPDATE scan_comparisons
		SET status = 'failed', error_code = 'interrupted', error_message = 'tentative interrompue, nombre maximum atteint', finished_at = ?
		WHERE status = 'running' AND attempt_count >= max_attempts`, model.FormatTime(now))
	if err != nil {
		return 0, 0, err
	}
	n, _ := res.RowsAffected()
	failed = int(n)
	res, err = s.db.ExecContext(ctx, `
		UPDATE scan_comparisons
		SET status = 'pending', started_at = NULL, next_retry_at = NULL
		WHERE status = 'running' AND attempt_count < max_attempts`)
	if err != nil {
		return requeued, failed, err
	}
	n, _ = res.RowsAffected()
	requeued = int(n)
	return requeued, failed, nil
}
