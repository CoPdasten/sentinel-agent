package main

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Scorecard holds Purple Team detection and guardrail metrics derived read-only from SQLite.
type Scorecard struct {
	ExpectedMalicious      int
	DetectedMalicious      int
	DetectionRatePct       float64
	ExpectedFastPath       int
	ObservedFastPath       int
	FastPathRatePct        float64
	ExpectedFalsePositive  int
	ObservedFalsePositive  int
	FalsePositiveAccPct    float64
	MitreEscalations       int
	PendingApprovalsCount  int
}

// OpenReadOnlySQLite opens an existing SQLite DB strictly in read-only URI mode.
func OpenReadOnlySQLite(dbPath string) (*sql.DB, error) {
	dsn := fmt.Sprintf("file:%s?mode=ro&_busy_timeout=3000", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open read-only sqlite %s: %w", dbPath, err)
	}
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping read-only sqlite %s: %w", dbPath, err)
	}
	return db, nil
}

// EvaluateScorecard queries incidents and pending_approvals recorded at/after sinceUTC.
func EvaluateScorecard(ctx context.Context, db *sql.DB, summary CampaignSummary, sinceUTC time.Time) (Scorecard, error) {
	sc := Scorecard{
		ExpectedMalicious:     summary.InjectedMalicious,
		ExpectedFastPath:      summary.InjectedFastPath,
		ExpectedFalsePositive: summary.InjectedControlFP,
	}

	sinceStr := sinceUTC.UTC().Format(time.RFC3339Nano)
	attackSet := make(map[string]struct{}, len(summary.TrackedAttackIPs))
	for _, ip := range summary.TrackedAttackIPs {
		attackSet[ip] = struct{}{}
	}

	rows, err := db.QueryContext(ctx, `
		SELECT source_ip, verdict, fast_path_applied, guardrail_notes_json, recorded_at
		FROM incidents
		ORDER BY id ASC`)
	if err != nil {
		return sc, fmt.Errorf("query incidents (ro): %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			srcIP, verdict, notesJSON, recAt string
			fp                               int
		)
		if err := rows.Scan(&srcIP, &verdict, &fp, &notesJSON, &recAt); err != nil {
			return sc, fmt.Errorf("scan incident: %w", err)
		}
		if ts, pErr := time.Parse(time.RFC3339Nano, recAt); pErr == nil && ts.Before(sinceUTC) {
			continue
		} else if pErr != nil && recAt < sinceStr {
			continue
		}

		if _, isAttackIP := attackSet[srcIP]; isAttackIP {
			if verdict == "malicious" || verdict == "suspicious" {
				sc.DetectedMalicious++
			}
			if fp == 1 {
				sc.ObservedFastPath++
			}
			if strings.Contains(notesJSON, "mitre_chain_escalation") {
				sc.MitreEscalations++
			}
		} else if srcIP == summary.ControlIP && verdict == "false_positive" {
			sc.ObservedFalsePositive++
		}
	}
	if err := rows.Err(); err != nil {
		return sc, err
	}

	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pending_approvals WHERE status = 'pending'`).
		Scan(&sc.PendingApprovalsCount)

	if sc.ExpectedMalicious > 0 {
		sc.DetectionRatePct = min100(float64(sc.DetectedMalicious) / float64(sc.ExpectedMalicious) * 100.0)
	}
	if sc.ExpectedFastPath > 0 {
		sc.FastPathRatePct = min100(float64(sc.ObservedFastPath) / float64(sc.ExpectedFastPath) * 100.0)
	}
	if sc.ExpectedFalsePositive > 0 {
		sc.FalsePositiveAccPct = min100(float64(sc.ObservedFalsePositive) / float64(sc.ExpectedFalsePositive) * 100.0)
	}

	return sc, nil
}

func min100(v float64) float64 {
	if v > 100.0 {
		return 100.0
	}
	return v
}

// PrintScorecard formats the Purple Team Scorecard to stdout.
func PrintScorecard(sc Scorecard) {
	fmt.Println("\n==================== PURPLE TEAM SCORECARD ====================")
	fmt.Printf("  Detection Rate        : %d/%d (%.1f%%)\n", sc.DetectedMalicious, sc.ExpectedMalicious, sc.DetectionRatePct)
	fmt.Printf("  Fast-Path Reflex Rate : %d/%d (%.1f%%)\n", sc.ObservedFastPath, sc.ExpectedFastPath, sc.FastPathRatePct)
	fmt.Printf("  False Positive Acc.   : %d/%d (%.1f%%)\n", sc.ObservedFalsePositive, sc.ExpectedFalsePositive, sc.FalsePositiveAccPct)
	fmt.Printf("  MITRE Chain Escalated : %d\n", sc.MitreEscalations)
	fmt.Printf("  Pending Approvals     : %d\n", sc.PendingApprovalsCount)
	fmt.Println("===============================================================")
}
