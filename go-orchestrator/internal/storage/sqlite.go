package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"

	"sentinel-agent/go-orchestrator/internal/protocol"
)

// HistoryStats summarizes persisted incident history and repeat-offender status for an IP/host.
type HistoryStats struct {
	PriorCountForIP     int
	PriorMaliciousForIP int
	PriorCountForHost   int
	IsRepeatOffender    bool
	LastEventType       string
	LastVerdict         string
	FirstSeen           string
	LastSeen            string
	RecentMitreTactics  []string
}

// HistoryStore abstracts persistent incident audit logging and repeat-offender lookups.
type HistoryStore interface {
	LookupHistory(ctx context.Context, sourceIP, host string) (HistoryStats, error)
	SaveIncident(ctx context.Context, evt protocol.SensorEvent, plan protocol.ResponsePlan) error
	UpdateExecutionReport(ctx context.Context, report protocol.ExecutionReport) error
	Close() error
}

// SQLiteStore implements HistoryStore backed by a local WAL-mode SQLite database.
type SQLiteStore struct {
	db *sql.DB
}

// OpenSQLite opens (or creates) a SQLite audit database at dbPath and initializes tables/indexes.
func OpenSQLite(dbPath string) (*SQLiteStore, error) {
	if dbPath == "" {
		dbPath = "./data/sentinel_audit.db"
	}
	isMem := dbPath == ":memory:"
	if !isMem {
		dir := filepath.Dir(dbPath)
		if dir != "." && dir != "" {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("create db dir %s: %w", dir, err)
			}
		}
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", dbPath, err)
	}

	// Single writer connection eliminates SQLITE_BUSY contention under concurrent goroutines.
	db.SetMaxOpenConns(1)

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA foreign_keys=ON;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("apply pragma %q: %w", p, err)
		}
	}

	const schema = `
CREATE TABLE IF NOT EXISTS incidents (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	event_id TEXT NOT NULL,
	timestamp_ns INTEGER NOT NULL,
	recorded_at TEXT NOT NULL,
	sensor_host TEXT NOT NULL,
	source TEXT NOT NULL,
	event_type TEXT NOT NULL,
	source_ip TEXT NOT NULL,
	dest_ip TEXT NOT NULL,
	dest_port INTEGER NOT NULL,
	triage_score INTEGER NOT NULL,
	fast_path_applied INTEGER NOT NULL,
	verdict TEXT NOT NULL,
	confidence REAL NOT NULL,
	severity TEXT NOT NULL,
	mitre_tactic TEXT NOT NULL,
	reasoning TEXT NOT NULL,
	guardrail_notes_json TEXT NOT NULL,
	actions_json TEXT NOT NULL,
	exec_mode TEXT NOT NULL DEFAULT '',
	exec_results_json TEXT NOT NULL DEFAULT '[]',
	exec_latency_us INTEGER NOT NULL DEFAULT 0,
	enrich_ms REAL NOT NULL,
	llm_ms REAL NOT NULL,
	guardrail_ms REAL NOT NULL,
	total_orch_ms REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incidents_event_id ON incidents(event_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_source_ip ON incidents(source_ip, id DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_sensor_host ON incidents(sensor_host, id DESC);

CREATE TABLE IF NOT EXISTS repeat_offenders (
	source_ip TEXT PRIMARY KEY,
	total_events INTEGER NOT NULL,
	malicious_count INTEGER NOT NULL,
	suspicious_count INTEGER NOT NULL,
	false_positive_count INTEGER NOT NULL,
	first_seen TEXT NOT NULL,
	last_seen TEXT NOT NULL,
	last_event_type TEXT NOT NULL,
	last_verdict TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS allowlist (
	ip TEXT PRIMARY KEY,
	label TEXT NOT NULL DEFAULT '',
	added_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pending_approvals (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	event_id TEXT NOT NULL,
	src_ip TEXT NOT NULL,
	mitre_tactic TEXT NOT NULL,
	proposed_actions_json TEXT NOT NULL,
	confidence REAL NOT NULL,
	reasoning TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'pending',
	created_at TEXT NOT NULL,
	resolved_at TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_pending_approvals_status ON pending_approvals(status, id DESC);`

	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init sqlite schema: %w", err)
	}

	if !isMem {
		_ = os.Chmod(dbPath, 0o600)
	}

	return &SQLiteStore{db: db}, nil
}

// Close closes the underlying SQLite connection pool.
func (s *SQLiteStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Ping verifies database connectivity for /healthz readiness checks.
func (s *SQLiteStore) Ping(ctx context.Context) error {
	if s == nil || s.db == nil {
		return errors.New("sqlite store not initialized")
	}
	return s.db.PingContext(ctx)
}

// LookupHistory returns prior incident counts and repeat-offender status for sourceIP and host.
func (s *SQLiteStore) LookupHistory(ctx context.Context, sourceIP, host string) (HistoryStats, error) {
	var stats HistoryStats

	if sourceIP != "" {
		row := s.db.QueryRowContext(ctx, `
			SELECT total_events, malicious_count, first_seen, last_seen, last_event_type, last_verdict
			FROM repeat_offenders
			WHERE source_ip = ?`, sourceIP)
		var (
			total     int
			malicious int
		)
		err := row.Scan(&total, &malicious, &stats.FirstSeen, &stats.LastSeen, &stats.LastEventType, &stats.LastVerdict)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return stats, fmt.Errorf("query repeat_offenders: %w", err)
		}
		if err == nil {
			stats.PriorCountForIP = total
			stats.PriorMaliciousForIP = malicious
			stats.IsRepeatOffender = malicious >= 1
		}

		// Collect MITRE tactics observed for the same source IP in the last 15 minutes.
		rows, qErr := s.db.QueryContext(ctx, `
			SELECT mitre_tactic, recorded_at
			FROM incidents
			WHERE source_ip = ? AND verdict != 'false_positive' AND mitre_tactic != ''
			ORDER BY id DESC
			LIMIT 32`, sourceIP)
		if qErr == nil {
			cutoff := time.Now().UTC().Add(-15 * time.Minute)
			seen := make(map[string]struct{})
			for rows.Next() {
				var tactic, recAt string
				if scanErr := rows.Scan(&tactic, &recAt); scanErr == nil {
					if ts, pErr := time.Parse(time.RFC3339Nano, recAt); pErr == nil && !ts.Before(cutoff) {
						if _, dup := seen[tactic]; !dup {
							seen[tactic] = struct{}{}
							stats.RecentMitreTactics = append(stats.RecentMitreTactics, tactic)
						}
					}
				}
			}
			_ = rows.Close()
		}
	}

	if host != "" {
		row := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM incidents WHERE sensor_host = ?`, host)
		if err := row.Scan(&stats.PriorCountForHost); err != nil {
			return stats, fmt.Errorf("query host count: %w", err)
		}
	}

	return stats, nil
}

// SaveIncident persists an evaluated incident and updates repeat_offenders atomically.
func (s *SQLiteStore) SaveIncident(ctx context.Context, evt protocol.SensorEvent, plan protocol.ResponsePlan) error {
	notesJSON, err := json.Marshal(nonNilSlice(plan.GuardrailNotes))
	if err != nil {
		return fmt.Errorf("marshal guardrail_notes: %w", err)
	}
	actionsJSON, err := json.Marshal(nonNilSlice(plan.Actions))
	if err != nil {
		return fmt.Errorf("marshal actions: %w", err)
	}

	nowRFC3339 := time.Now().UTC().Format(time.RFC3339Nano)
	fastPathInt := 0
	if evt.FastPathApplied {
		fastPathInt = 1
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	_, err = tx.ExecContext(ctx, `
		INSERT INTO incidents (
			event_id, timestamp_ns, recorded_at, sensor_host, source, event_type,
			source_ip, dest_ip, dest_port, triage_score, fast_path_applied,
			verdict, confidence, severity, mitre_tactic, reasoning,
			guardrail_notes_json, actions_json,
			enrich_ms, llm_ms, guardrail_ms, total_orch_ms
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		evt.EventID, evt.TimestampNs, nowRFC3339, evt.SensorHost, evt.Source, evt.EventType,
		evt.SourceIP, evt.DestIP, int(evt.DestPort), evt.TriageScore, fastPathInt,
		plan.Verdict, plan.Confidence, plan.Severity, plan.MitreTactic, plan.Reasoning,
		string(notesJSON), string(actionsJSON),
		plan.Latency.EnrichMs, plan.Latency.LLMMs, plan.Latency.GuardrailMs, plan.Latency.TotalOrchestratorMs,
	)
	if err != nil {
		return fmt.Errorf("insert incident: %w", err)
	}

	if evt.SourceIP != "" {
		malInc, suspInc, fpInc := 0, 0, 0
		switch plan.Verdict {
		case protocol.VerdictMalicious:
			malInc = 1
		case protocol.VerdictSuspicious:
			suspInc = 1
		case protocol.VerdictFalsePositive:
			fpInc = 1
		}

		_, err = tx.ExecContext(ctx, `
			INSERT INTO repeat_offenders (
				source_ip, total_events, malicious_count, suspicious_count, false_positive_count,
				first_seen, last_seen, last_event_type, last_verdict
			) VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(source_ip) DO UPDATE SET
				total_events = total_events + 1,
				malicious_count = malicious_count + excluded.malicious_count,
				suspicious_count = suspicious_count + excluded.suspicious_count,
				false_positive_count = false_positive_count + excluded.false_positive_count,
				last_seen = excluded.last_seen,
				last_event_type = excluded.last_event_type,
				last_verdict = excluded.last_verdict`,
			evt.SourceIP, malInc, suspInc, fpInc,
			nowRFC3339, nowRFC3339, evt.EventType, plan.Verdict,
		)
		if err != nil {
			return fmt.Errorf("upsert repeat_offenders: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit incident tx: %w", err)
	}
	return nil
}

// UpdateExecutionReport records Frame 3 execution verification on the latest matching incident row.
func (s *SQLiteStore) UpdateExecutionReport(ctx context.Context, report protocol.ExecutionReport) error {
	resultsJSON, err := json.Marshal(nonNilSlice(report.Results))
	if err != nil {
		return fmt.Errorf("marshal exec results: %w", err)
	}

	_, err = s.db.ExecContext(ctx, `
		UPDATE incidents
		SET exec_mode = ?, exec_results_json = ?, exec_latency_us = ?
		WHERE id = (SELECT id FROM incidents WHERE event_id = ? ORDER BY id DESC LIMIT 1)`,
		report.Mode, string(resultsJSON), int64(report.TotalExecLatencyUs), report.EventID,
	)
	if err != nil {
		return fmt.Errorf("update execution report: %w", err)
	}
	return nil
}

// AllowlistEntry represents a dynamically persisted trusted IP address.
type AllowlistEntry struct {
	IP      string `json:"ip"`
	Label   string `json:"label"`
	AddedAt string `json:"added_at"`
}

// RepeatOffenderRow represents an aggregated IP record in repeat_offenders.
type RepeatOffenderRow struct {
	SourceIP           string `json:"source_ip"`
	TotalEvents        int    `json:"total_events"`
	MaliciousCount     int    `json:"malicious_count"`
	SuspiciousCount    int    `json:"suspicious_count"`
	FalsePositiveCount int    `json:"false_positive_count"`
	FirstSeen          string `json:"first_seen"`
	LastSeen           string `json:"last_seen"`
	LastEventType      string `json:"last_event_type"`
	LastVerdict        string `json:"last_verdict"`
}

// IncidentSummaryRow is a concise row returned by GetSummary.
type IncidentSummaryRow struct {
	ID              int64   `json:"id"`
	EventID         string  `json:"event_id"`
	RecordedAt      string  `json:"recorded_at"`
	SourceIP        string  `json:"source_ip"`
	EventType       string  `json:"event_type"`
	Verdict         string  `json:"verdict"`
	Confidence      float64 `json:"confidence"`
	FastPathApplied bool    `json:"fast_path_applied"`
	ExecMode        string  `json:"exec_mode"`
}

// AuditSummary aggregates counts, top repeat offenders, and recent incidents.
type AuditSummary struct {
	TotalIncidents     int                  `json:"total_incidents"`
	MaliciousCount     int                  `json:"malicious_count"`
	SuspiciousCount    int                  `json:"suspicious_count"`
	FalsePositiveCount int                  `json:"false_positive_count"`
	FastPathCount      int                  `json:"fast_path_count"`
	AllowlistCount     int                  `json:"allowlist_count"`
	RepeatOffenders    []RepeatOffenderRow  `json:"repeat_offenders"`
	RecentIncidents    []IncidentSummaryRow `json:"recent_incidents"`
}

// PruneOlderThan deletes incidents and stale repeat_offenders older than the given number of days.
func (s *SQLiteStore) PruneOlderThan(ctx context.Context, days int) (int64, error) {
	if days < 0 {
		return 0, fmt.Errorf("days must be >= 0, got %d", days)
	}
	cutoff := time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour).Format(time.RFC3339Nano)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin prune tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `DELETE FROM incidents WHERE recorded_at < ?`, cutoff)
	if err != nil {
		return 0, fmt.Errorf("prune incidents: %w", err)
	}
	deleted, _ := res.RowsAffected()

	if _, err := tx.ExecContext(ctx, `DELETE FROM repeat_offenders WHERE last_seen < ?`, cutoff); err != nil {
		return 0, fmt.Errorf("prune repeat_offenders: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit prune tx: %w", err)
	}

	_, _ = s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE);`)
	return deleted, nil
}

// AddAllowlistIP validates and persists a trusted IP in the dynamic allowlist table.
func (s *SQLiteStore) AddAllowlistIP(ctx context.Context, ip, label string) error {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return fmt.Errorf("invalid IP %q: %w", ip, err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO allowlist (ip, label, added_at) VALUES (?, ?, ?)
		ON CONFLICT(ip) DO UPDATE SET label = excluded.label`,
		addr.String(), label, now,
	)
	if err != nil {
		return fmt.Errorf("upsert allowlist: %w", err)
	}
	return nil
}

// RemoveAllowlistIP deletes an IP from the dynamic allowlist table.
func (s *SQLiteStore) RemoveAllowlistIP(ctx context.Context, ip string) (bool, error) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false, fmt.Errorf("invalid IP %q: %w", ip, err)
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM allowlist WHERE ip = ?`, addr.String())
	if err != nil {
		return false, fmt.Errorf("delete allowlist: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ListAllowlist returns all persisted allowlist entries ordered by IP.
func (s *SQLiteStore) ListAllowlist(ctx context.Context) ([]AllowlistEntry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT ip, label, added_at FROM allowlist ORDER BY ip ASC`)
	if err != nil {
		return nil, fmt.Errorf("query allowlist: %w", err)
	}
	defer rows.Close()

	entries := make([]AllowlistEntry, 0)
	for rows.Next() {
		var e AllowlistEntry
		if err := rows.Scan(&e.IP, &e.Label, &e.AddedAt); err != nil {
			return nil, fmt.Errorf("scan allowlist: %w", err)
		}
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

// ListRepeatOffenders returns tracked source IPs with malicious_count >= minMalicious.
func (s *SQLiteStore) ListRepeatOffenders(ctx context.Context, minMalicious int) ([]RepeatOffenderRow, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT source_ip, total_events, malicious_count, suspicious_count, false_positive_count,
		       first_seen, last_seen, last_event_type, last_verdict
		FROM repeat_offenders
		WHERE malicious_count >= ?
		ORDER BY malicious_count DESC, total_events DESC, source_ip ASC`, minMalicious)
	if err != nil {
		return nil, fmt.Errorf("query repeat_offenders: %w", err)
	}
	defer rows.Close()

	out := make([]RepeatOffenderRow, 0)
	for rows.Next() {
		var r RepeatOffenderRow
		if err := rows.Scan(
			&r.SourceIP, &r.TotalEvents, &r.MaliciousCount, &r.SuspiciousCount, &r.FalsePositiveCount,
			&r.FirstSeen, &r.LastSeen, &r.LastEventType, &r.LastVerdict,
		); err != nil {
			return nil, fmt.Errorf("scan repeat_offenders: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetSummary returns aggregate incident counts, repeat offenders, and recent incidents.
func (s *SQLiteStore) GetSummary(ctx context.Context, recentLimit int) (AuditSummary, error) {
	if recentLimit <= 0 {
		recentLimit = 10
	}
	var sum AuditSummary

	err := s.db.QueryRowContext(ctx, `
		SELECT
			COUNT(*),
			COALESCE(SUM(CASE WHEN verdict = 'malicious' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN verdict = 'suspicious' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN verdict = 'false_positive' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN fast_path_applied = 1 THEN 1 ELSE 0 END), 0)
		FROM incidents`).Scan(
		&sum.TotalIncidents, &sum.MaliciousCount, &sum.SuspiciousCount,
		&sum.FalsePositiveCount, &sum.FastPathCount,
	)
	if err != nil {
		return sum, fmt.Errorf("query incident totals: %w", err)
	}

	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM allowlist`).Scan(&sum.AllowlistCount); err != nil {
		return sum, fmt.Errorf("query allowlist count: %w", err)
	}

	offenders, err := s.ListRepeatOffenders(ctx, 1)
	if err != nil {
		return sum, err
	}
	sum.RepeatOffenders = offenders

	rows, err := s.db.QueryContext(ctx, `
		SELECT id, event_id, recorded_at, source_ip, event_type, verdict, confidence, fast_path_applied, exec_mode
		FROM incidents
		ORDER BY id DESC
		LIMIT ?`, recentLimit)
	if err != nil {
		return sum, fmt.Errorf("query recent incidents: %w", err)
	}
	defer rows.Close()

	sum.RecentIncidents = make([]IncidentSummaryRow, 0, recentLimit)
	for rows.Next() {
		var (
			row protocolRowScan
		)
		if err := rows.Scan(
			&row.id, &row.eventID, &row.recordedAt, &row.sourceIP, &row.eventType,
			&row.verdict, &row.confidence, &row.fp, &row.execMode,
		); err != nil {
			return sum, fmt.Errorf("scan recent incident: %w", err)
		}
		sum.RecentIncidents = append(sum.RecentIncidents, IncidentSummaryRow{
			ID:              row.id,
			EventID:         row.eventID,
			RecordedAt:      row.recordedAt,
			SourceIP:        row.sourceIP,
			EventType:       row.eventType,
			Verdict:         row.verdict,
			Confidence:      row.confidence,
			FastPathApplied: row.fp == 1,
			ExecMode:        row.execMode,
		})
	}
	return sum, rows.Err()
}

type protocolRowScan struct {
	id         int64
	eventID    string
	recordedAt string
	sourceIP   string
	eventType  string
	verdict    string
	confidence float64
	fp         int
	execMode   string
}

func nonNilSlice[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// PendingApproval represents an analyst-approval queue item for medium/high-confidence threats.
type PendingApproval struct {
	ID                  int64                     `json:"id"`
	EventID             string                    `json:"event_id"`
	SrcIP               string                    `json:"src_ip"`
	MitreTactic         string                    `json:"mitre_tactic"`
	ProposedActionsJSON string                    `json:"proposed_actions_json"`
	ProposedActions     []protocol.ResponseAction `json:"proposed_actions"`
	Confidence          float64                   `json:"confidence"`
	Reasoning           string                    `json:"reasoning"`
	Status              string                    `json:"status"`
	CreatedAt           string                    `json:"created_at"`
	ResolvedAt          string                    `json:"resolved_at,omitempty"`
}

// CreatePendingApproval queues proposed destructive actions for analyst review.
func (s *SQLiteStore) CreatePendingApproval(ctx context.Context, evt protocol.SensorEvent, plan protocol.ResponsePlan, proposed []protocol.ResponseAction) (int64, error) {
	actionsJSON, err := json.Marshal(nonNilSlice(proposed))
	if err != nil {
		return 0, fmt.Errorf("marshal proposed actions: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO pending_approvals (
			event_id, src_ip, mitre_tactic, proposed_actions_json,
			confidence, reasoning, status, created_at
		) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)`,
		evt.EventID, evt.SourceIP, plan.MitreTactic, string(actionsJSON),
		plan.Confidence, plan.Reasoning, now,
	)
	if err != nil {
		return 0, fmt.Errorf("insert pending_approval: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("last insert id: %w", err)
	}
	return id, nil
}

// ListPendingApprovals returns approval queue entries matching statusFilter (empty returns all).
func (s *SQLiteStore) ListPendingApprovals(ctx context.Context, statusFilter string) ([]PendingApproval, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if statusFilter != "" {
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, event_id, src_ip, mitre_tactic, proposed_actions_json,
			       confidence, reasoning, status, created_at, resolved_at
			FROM pending_approvals
			WHERE status = ?
			ORDER BY id ASC`, statusFilter)
	} else {
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, event_id, src_ip, mitre_tactic, proposed_actions_json,
			       confidence, reasoning, status, created_at, resolved_at
			FROM pending_approvals
			ORDER BY id DESC`)
	}
	if err != nil {
		return nil, fmt.Errorf("query pending_approvals: %w", err)
	}
	defer rows.Close()

	out := make([]PendingApproval, 0)
	for rows.Next() {
		var item PendingApproval
		if err := rows.Scan(
			&item.ID, &item.EventID, &item.SrcIP, &item.MitreTactic, &item.ProposedActionsJSON,
			&item.Confidence, &item.Reasoning, &item.Status, &item.CreatedAt, &item.ResolvedAt,
		); err != nil {
			return nil, fmt.Errorf("scan pending_approval: %w", err)
		}
		_ = json.Unmarshal([]byte(item.ProposedActionsJSON), &item.ProposedActions)
		out = append(out, item)
	}
	return out, rows.Err()
}

// ResolvePendingApproval transitions a pending item to approved or rejected.
func (s *SQLiteStore) ResolvePendingApproval(ctx context.Context, id int64, status string) (PendingApproval, error) {
	if status != "approved" && status != "rejected" {
		return PendingApproval{}, fmt.Errorf("invalid approval status %q", status)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := s.db.ExecContext(ctx, `
		UPDATE pending_approvals
		SET status = ?, resolved_at = ?
		WHERE id = ? AND status = 'pending'`, status, now, id)
	if err != nil {
		return PendingApproval{}, fmt.Errorf("update pending_approval: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return PendingApproval{}, fmt.Errorf("pending approval #%d not found or already resolved", id)
	}

	var item PendingApproval
	err = s.db.QueryRowContext(ctx, `
		SELECT id, event_id, src_ip, mitre_tactic, proposed_actions_json,
		       confidence, reasoning, status, created_at, resolved_at
		FROM pending_approvals WHERE id = ?`, id).Scan(
		&item.ID, &item.EventID, &item.SrcIP, &item.MitreTactic, &item.ProposedActionsJSON,
		&item.Confidence, &item.Reasoning, &item.Status, &item.CreatedAt, &item.ResolvedAt,
	)
	if err != nil {
		return PendingApproval{}, fmt.Errorf("reload pending_approval: %w", err)
	}
	_ = json.Unmarshal([]byte(item.ProposedActionsJSON), &item.ProposedActions)
	return item, nil
}
