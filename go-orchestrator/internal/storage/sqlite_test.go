package storage

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sentinel-agent/go-orchestrator/internal/protocol"
)

func TestSQLitePersistenceAcrossReopenAndRepeatOffender(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "sentinel_audit.db")
	ctx := context.Background()

	store, err := OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite failed: %v", err)
	}

	evt := protocol.SensorEvent{
		EventID:         "evt-sqlite-1",
		TimestampNs:     1733596741000000000,
		SensorHost:      "mac-audit-01",
		Source:          "auth_log",
		EventType:       "ssh_brute_force_payload",
		TriageScore:     95,
		FastPathApplied: true,
		SourceIP:        "185.220.101.42",
		DestIP:          "10.0.1.15",
		DestPort:        22,
	}
	plan := protocol.ResponsePlan{
		EventID:        "evt-sqlite-1",
		Verdict:        protocol.VerdictMalicious,
		Confidence:     0.95,
		Severity:       protocol.SeverityCritical,
		MitreTactic:    "Credential Access",
		Reasoning:      "SSH brute force followed by curl dropper",
		GuardrailNotes: []string{"fast_path_complete: no duplicate remediation emitted"},
		Actions: []protocol.ResponseAction{
			{
				ActionID: "act-evt-sqlite-1-1",
				Type:     protocol.ActionNoAction,
				Target:   "185.220.101.42",
				Reason:   "Already contained by Fast-Path",
				DryRun:   true,
			},
		},
		Latency: protocol.LatencyMetrics{
			EnrichMs:            0.05,
			LLMMs:               12.5,
			GuardrailMs:         0.02,
			TotalOrchestratorMs: 12.6,
		},
	}

	if err := store.SaveIncident(ctx, evt, plan); err != nil {
		t.Fatalf("SaveIncident failed: %v", err)
	}

	report := protocol.ExecutionReport{
		EventID: "evt-sqlite-1",
		Mode:    "simulation",
		Results: []protocol.ActionResult{
			{
				ActionID:      "act-evt-sqlite-1-1",
				Type:          protocol.ActionNoAction,
				Target:        "185.220.101.42",
				Status:        "skipped",
				Detail:        "Already contained",
				Verified:      true,
				ExecLatencyUs: 7,
			},
		},
		TotalExecLatencyUs: 7,
	}
	if err := store.UpdateExecutionReport(ctx, report); err != nil {
		t.Fatalf("UpdateExecutionReport failed: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	// Reopen DB from disk to verify persistence across process restarts.
	reopened, err := OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("reopen OpenSQLite failed: %v", err)
	}
	defer reopened.Close()

	stats, err := reopened.LookupHistory(ctx, "185.220.101.42", "mac-audit-01")
	if err != nil {
		t.Fatalf("LookupHistory failed: %v", err)
	}
	if stats.PriorCountForIP != 1 || stats.PriorMaliciousForIP != 1 || !stats.IsRepeatOffender {
		t.Fatalf("unexpected repeat-offender stats: %+v", stats)
	}
	if stats.PriorCountForHost != 1 || stats.LastVerdict != protocol.VerdictMalicious {
		t.Fatalf("unexpected host/verdict stats: %+v", stats)
	}

	var (
		execMode    string
		execResults string
		actionsJSON string
		notesJSON   string
	)
	err = reopened.db.QueryRowContext(ctx, `
		SELECT exec_mode, exec_results_json, actions_json, guardrail_notes_json
		FROM incidents WHERE event_id = ?`, "evt-sqlite-1").
		Scan(&execMode, &execResults, &actionsJSON, &notesJSON)
	if err != nil {
		t.Fatalf("query persisted audit row failed: %v", err)
	}
	if execMode != "simulation" || !strings.Contains(execResults, "Already contained") ||
		!strings.Contains(actionsJSON, "no_action") || !strings.Contains(notesJSON, "fast_path_complete") {
		t.Fatalf("persisted audit columns mismatch: mode=%q results=%q actions=%q notes=%q",
			execMode, execResults, actionsJSON, notesJSON)
	}
}

func TestSQLiteRetentionPruneAndAllowlistCRUD(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "retention_allowlist.db")
	ctx := context.Background()

	store, err := OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite failed: %v", err)
	}
	defer store.Close()

	// Allowlist CRUD
	if err := store.AddAllowlistIP(ctx, "10.0.0.50", "ci-runner"); err != nil {
		t.Fatalf("AddAllowlistIP failed: %v", err)
	}
	list, err := store.ListAllowlist(ctx)
	if err != nil || len(list) != 1 || list[0].IP != "10.0.0.50" || list[0].Label != "ci-runner" {
		t.Fatalf("unexpected allowlist: %+v err=%v", list, err)
	}

	// Insert 1 fresh incident and 1 backdated (45 days old) incident.
	freshEvt := protocol.SensorEvent{EventID: "evt-fresh", SourceIP: "185.220.101.42", EventType: "ssh_bf"}
	oldEvt := protocol.SensorEvent{EventID: "evt-old", SourceIP: "198.51.100.99", EventType: "scan"}
	plan := protocol.ResponsePlan{Verdict: protocol.VerdictMalicious, Confidence: 0.9, Severity: protocol.SeverityHigh}

	if err := store.SaveIncident(ctx, freshEvt, plan); err != nil {
		t.Fatalf("SaveIncident fresh: %v", err)
	}
	if err := store.SaveIncident(ctx, oldEvt, plan); err != nil {
		t.Fatalf("SaveIncident old: %v", err)
	}

	oldTS := time.Now().UTC().Add(-45 * 24 * time.Hour).Format(time.RFC3339Nano)
	if _, err := store.db.ExecContext(ctx, `UPDATE incidents SET recorded_at = ? WHERE event_id = 'evt-old'`, oldTS); err != nil {
		t.Fatalf("backdate incident: %v", err)
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE repeat_offenders SET last_seen = ? WHERE source_ip = '198.51.100.99'`, oldTS); err != nil {
		t.Fatalf("backdate repeat_offenders: %v", err)
	}

	pruned, err := store.PruneOlderThan(ctx, 30)
	if err != nil {
		t.Fatalf("PruneOlderThan failed: %v", err)
	}
	if pruned != 1 {
		t.Fatalf("expected 1 pruned incident, got %d", pruned)
	}

	sum, err := store.GetSummary(ctx, 5)
	if err != nil {
		t.Fatalf("GetSummary failed: %v", err)
	}
	if sum.TotalIncidents != 1 || len(sum.RepeatOffenders) != 1 || sum.RepeatOffenders[0].SourceIP != "185.220.101.42" {
		t.Fatalf("unexpected summary after prune: %+v", sum)
	}

	removed, err := store.RemoveAllowlistIP(ctx, "10.0.0.50")
	if err != nil || !removed {
		t.Fatalf("RemoveAllowlistIP failed: removed=%v err=%v", removed, err)
	}
	listAfter, _ := store.ListAllowlist(ctx)
	if len(listAfter) != 0 {
		t.Fatalf("expected empty allowlist after remove, got %+v", listAfter)
	}
}

func TestSQLitePendingApprovalsAndRecentMitreTactics(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "approvals_mitre.db")
	ctx := context.Background()

	store, err := OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite failed: %v", err)
	}
	defer store.Close()

	evt := protocol.SensorEvent{
		EventID:   "evt-mitre-1",
		SourceIP:  "198.51.100.44",
		EventType: "ssh_brute_force",
	}
	plan := protocol.ResponsePlan{
		EventID:     evt.EventID,
		Verdict:     protocol.VerdictMalicious,
		Confidence:  0.85,
		Severity:    protocol.SeverityHigh,
		MitreTactic: "Credential Access",
		Reasoning:   "SSH brute force burst",
	}
	if err := store.SaveIncident(ctx, evt, plan); err != nil {
		t.Fatalf("SaveIncident failed: %v", err)
	}

	stats, err := store.LookupHistory(ctx, "198.51.100.44", "")
	if err != nil {
		t.Fatalf("LookupHistory failed: %v", err)
	}
	if len(stats.RecentMitreTactics) != 1 || stats.RecentMitreTactics[0] != "Credential Access" {
		t.Fatalf("expected RecentMitreTactics=[Credential Access], got %+v", stats.RecentMitreTactics)
	}

	proposed := []protocol.ResponseAction{
		{ActionID: "act-1", Type: protocol.ActionBlockIP, Target: "198.51.100.44", DryRun: true},
	}
	id1, err := store.CreatePendingApproval(ctx, evt, plan, proposed)
	if err != nil || id1 <= 0 {
		t.Fatalf("CreatePendingApproval #1 failed: id=%d err=%v", id1, err)
	}
	id2, err := store.CreatePendingApproval(ctx, evt, plan, proposed)
	if err != nil || id2 <= id1 {
		t.Fatalf("CreatePendingApproval #2 failed: id=%d err=%v", id2, err)
	}

	pending, err := store.ListPendingApprovals(ctx, "pending")
	if err != nil || len(pending) != 2 {
		t.Fatalf("expected 2 pending approvals, got %d err=%v", len(pending), err)
	}

	approved, err := store.ResolvePendingApproval(ctx, id1, "approved")
	if err != nil || approved.Status != "approved" || approved.ResolvedAt == "" {
		t.Fatalf("ResolvePendingApproval approve failed: %+v err=%v", approved, err)
	}
	rejected, err := store.ResolvePendingApproval(ctx, id2, "rejected")
	if err != nil || rejected.Status != "rejected" {
		t.Fatalf("ResolvePendingApproval reject failed: %+v err=%v", rejected, err)
	}

	if _, err := store.ResolvePendingApproval(ctx, id1, "approved"); err == nil {
		t.Fatalf("expected error re-resolving already approved item")
	}

	remaining, err := store.ListPendingApprovals(ctx, "pending")
	if err != nil || len(remaining) != 0 {
		t.Fatalf("expected 0 remaining pending items, got %d err=%v", len(remaining), err)
	}
}
