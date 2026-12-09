-- Schema v1. No ON DELETE CASCADE: history is not removed implicitly.
-- schema_migrations is created by the migrator before this script runs.

CREATE TABLE projects (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    root_path TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE UNIQUE INDEX idx_projects_root ON projects(root_path);

CREATE TABLE scans (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id),
    target_path TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    created_at TEXT NOT NULL,
    error_message TEXT NOT NULL DEFAULT '',
    config_snapshot TEXT NOT NULL,
    partial INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX idx_scans_project ON scans(project_id);
CREATE INDEX idx_scans_status ON scans(status);

CREATE TABLE scan_engines (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(id),
    engine_name TEXT NOT NULL,
    status TEXT NOT NULL,
    version TEXT NOT NULL DEFAULT '',
    started_at TEXT,
    finished_at TEXT,
    error_code TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT '',
    findings_count INTEGER NOT NULL DEFAULT 0,
    warnings TEXT NOT NULL DEFAULT '[]',
    reliable INTEGER NOT NULL DEFAULT 0,
    UNIQUE (scan_id, engine_name)
);

CREATE TABLE findings (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(id),
    engine_name TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT,
    severity_quality TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    file_path TEXT NOT NULL DEFAULT '',
    start_line INTEGER NOT NULL DEFAULT 0,
    end_line INTEGER NOT NULL DEFAULT 0,
    fingerprint TEXT NOT NULL DEFAULT '',
    matchable INTEGER NOT NULL DEFAULT 0,
    references_json TEXT NOT NULL DEFAULT '[]',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX idx_findings_scan ON findings(scan_id);
CREATE INDEX idx_findings_severity ON findings(severity);
CREATE INDEX idx_findings_fp ON findings(fingerprint);

-- Empty fingerprints must not collide with each other.
CREATE UNIQUE INDEX idx_findings_fp_unique
    ON findings(scan_id, engine_name, fingerprint)
    WHERE fingerprint <> '';

CREATE TABLE engine_artifacts (
    id TEXT PRIMARY KEY,
    scan_engine_id TEXT NOT NULL REFERENCES scan_engines(id),
    relative_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    sanitized INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE scan_metadata (
    scan_id TEXT PRIMARY KEY REFERENCES scans(id),
    discovery_json TEXT NOT NULL,
    git_branch TEXT NOT NULL DEFAULT '',
    git_commit TEXT NOT NULL DEFAULT ''
);

CREATE TABLE scan_comparisons (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id),
    baseline_scan_id TEXT REFERENCES scans(id),
    current_scan_id TEXT NOT NULL REFERENCES scans(id),
    comparison_mode TEXT NOT NULL,
    status TEXT NOT NULL,
    algorithm_version TEXT NOT NULL,
    warnings TEXT NOT NULL DEFAULT '[]',
    attempt_count INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    last_attempt_at TEXT,
    next_retry_at TEXT,
    error_code TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT '',
    count_new INTEGER NOT NULL DEFAULT 0,
    count_persisting INTEGER NOT NULL DEFAULT 0,
    count_not_observed INTEGER NOT NULL DEFAULT 0,
    count_reappeared INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT
);

CREATE INDEX idx_cmp_project ON scan_comparisons(project_id);
CREATE INDEX idx_cmp_status ON scan_comparisons(status);

CREATE TABLE scan_comparison_engines (
    id TEXT PRIMARY KEY,
    comparison_id TEXT NOT NULL REFERENCES scan_comparisons(id),
    engine_name TEXT NOT NULL,
    baseline_scan_engine_id TEXT,
    current_scan_engine_id TEXT,
    comparability_status TEXT NOT NULL,
    baseline_version TEXT NOT NULL DEFAULT '',
    current_version TEXT NOT NULL DEFAULT '',
    warnings TEXT NOT NULL DEFAULT '[]',
    count_new INTEGER NOT NULL DEFAULT 0,
    count_persisting INTEGER NOT NULL DEFAULT 0,
    count_not_observed INTEGER NOT NULL DEFAULT 0,
    count_reappeared INTEGER NOT NULL DEFAULT 0,
    UNIQUE (comparison_id, engine_name)
);

CREATE TABLE scan_comparison_items (
    id TEXT PRIMARY KEY,
    comparison_id TEXT NOT NULL REFERENCES scan_comparisons(id),
    engine_name TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    previous_finding_id TEXT,
    current_finding_id TEXT,
    presence_status TEXT NOT NULL,
    change_flags TEXT NOT NULL,
    previous_severity TEXT,
    current_severity TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (comparison_id, engine_name, fingerprint)
);

CREATE TABLE vulnerability_records (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id),
    engine_name TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    status TEXT NOT NULL,
    justification TEXT NOT NULL DEFAULT '',
    assignee TEXT NOT NULL DEFAULT '',
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    resolved_at TEXT,
    expires_at TEXT,
    title TEXT NOT NULL DEFAULT '',
    severity TEXT,
    file_path TEXT NOT NULL DEFAULT '',
    UNIQUE (project_id, engine_name, fingerprint)
);

CREATE INDEX idx_vuln_project ON vulnerability_records(project_id);
CREATE INDEX idx_vuln_fp ON vulnerability_records(fingerprint);

CREATE TABLE vulnerability_history (
    id TEXT PRIMARY KEY,
    vulnerability_id TEXT NOT NULL REFERENCES vulnerability_records(id),
    old_status TEXT,
    new_status TEXT NOT NULL,
    justification TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE vulnerability_findings (
    vulnerability_id TEXT NOT NULL REFERENCES vulnerability_records(id),
    finding_id TEXT NOT NULL REFERENCES findings(id),
    PRIMARY KEY (vulnerability_id, finding_id)
);
