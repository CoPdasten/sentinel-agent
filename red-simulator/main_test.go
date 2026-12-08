package main

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func TestBuildCampaignsHasThreeTiersAndControl(t *testing.T) {
	steps, summary := BuildCampaigns()
	if len(steps) < 7 {
		t.Fatalf("expected multi-campaign 3-tier steps + control, got %d", len(steps))
	}
	if summary.InjectedMalicious != 6 || summary.InjectedFastPath != 2 || summary.InjectedControlFP != 1 {
		t.Fatalf("unexpected campaign summary: %+v", summary)
	}
}

func TestReadOnlyScorecardAndWriteRejection(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "purple_ro.db")
	rwDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open rw db: %v", err)
	}
	_, err = rwDB.Exec(`
		CREATE TABLE incidents (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			source_ip TEXT,
			verdict TEXT,
			fast_path_applied INTEGER,
			guardrail_notes_json TEXT,
			recorded_at TEXT
		);
		CREATE TABLE pending_approvals (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			status TEXT
		);`)
	if err != nil {
		t.Fatalf("create schema: %v", err)
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = rwDB.Exec(`
		INSERT INTO incidents (source_ip, verdict, fast_path_applied, guardrail_notes_json, recorded_at) VALUES
		('198.51.100.44', 'malicious', 0, '["approval_required"]', ?),
		('198.51.100.44', 'malicious', 0, '["mitre_chain_escalation"]', ?),
		('198.51.100.44', 'malicious', 1, '[]', ?),
		('203.0.113.77', 'malicious', 0, '[]', ?),
		('203.0.113.77', 'malicious', 1, '[]', ?),
		('203.0.113.77', 'malicious', 0, '["mitre_chain_escalation"]', ?),
		('10.0.0.10', 'false_positive', 0, '[]', ?);
		INSERT INTO pending_approvals (status) VALUES ('pending');`,
		now, now, now, now, now, now, now)
	if err != nil {
		t.Fatalf("seed rows: %v", err)
	}
	_ = rwDB.Close()

	roDB, err := OpenReadOnlySQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenReadOnlySQLite failed: %v", err)
	}
	defer roDB.Close()

	// Confirm read-only connection strictly rejects mutations.
	if _, err := roDB.Exec(`DELETE FROM incidents`); err == nil {
		t.Fatalf("expected read-only SQLite connection to reject DELETE")
	}

	_, summary := BuildCampaigns()
	sc, err := EvaluateScorecard(context.Background(), roDB, summary, time.Now().UTC().Add(-1*time.Minute))
	if err != nil {
		t.Fatalf("EvaluateScorecard failed: %v", err)
	}
	if sc.DetectedMalicious != 6 || sc.DetectionRatePct != 100.0 {
		t.Fatalf("expected 6/6 (100%%) detection, got %+v", sc)
	}
	if sc.ObservedFastPath != 2 || sc.FastPathRatePct != 100.0 {
		t.Fatalf("expected 2/2 (100%%) fast-path, got %+v", sc)
	}
	if sc.ObservedFalsePositive != 1 || sc.FalsePositiveAccPct != 100.0 {
		t.Fatalf("expected 1/1 (100%%) FP accuracy, got %+v", sc)
	}
	if sc.MitreEscalations != 2 || sc.PendingApprovalsCount != 1 {
		t.Fatalf("expected 2 MITRE escalations and 1 pending approval, got %+v", sc)
	}
}
