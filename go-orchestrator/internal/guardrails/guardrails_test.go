package guardrails

import (
	"os"
	"strings"
	"testing"

	"sentinel-agent/go-orchestrator/internal/llm"
	"sentinel-agent/go-orchestrator/internal/protocol"
	"sentinel-agent/go-orchestrator/internal/tools"
)

func TestGuardrailsBlocksProtectedProcessesAndPIDs(t *testing.T) {
	eng := NewEngine(DefaultConfig(true, 0.70))

	evt := protocol.SensorEvent{
		EventID:  "evt-guard-proc",
		SourceIP: "185.220.101.42",
		Process: &protocol.ProcessInfo{
			PID:        6390,
			PPID:       2104,
			Name:       "bash",
			ParentName: "nginx",
		},
	}
	enriched := tools.EnrichedContext{}

	dec := llm.Decision{
		Verdict:    protocol.VerdictMalicious,
		Confidence: 0.96,
		Severity:   protocol.SeverityCritical,
		Actions: []llm.ProposedAction{
			{Type: protocol.ActionKillProcess, Target: "sshd", PID: 1024, ProcessName: "/usr/sbin/sshd"},
			{Type: protocol.ActionKillProcess, Target: "nginx_parent", PID: 2104, ProcessName: "worker"},
			{Type: protocol.ActionKillProcess, Target: "init", PID: 1, ProcessName: "init"},
			{Type: protocol.ActionKillProcess, Target: "ollama", PID: 5555, ProcessName: "ollama"},
			{Type: protocol.ActionKillProcess, Target: "self", PID: os.Getpid(), ProcessName: "test"},
			{Type: protocol.ActionKillProcess, Target: "bash", PID: 6390, ProcessName: "bash"},
		},
	}

	plan, _ := eng.Evaluate(evt, enriched, dec)
	if len(plan.Actions) != 1 {
		t.Fatalf("expected only 1 surviving action (bash PID 6390), got %d: %+v", len(plan.Actions), plan.Actions)
	}
	if plan.Actions[0].PID != 6390 || plan.Actions[0].ProcessName != "bash" {
		t.Fatalf("unexpected surviving action: %+v", plan.Actions[0])
	}
	if len(plan.GuardrailNotes) != 5 {
		t.Fatalf("expected 5 guardrail block notes, got %d: %v", len(plan.GuardrailNotes), plan.GuardrailNotes)
	}
}

func TestGuardrailsBlocksProtectedIPs(t *testing.T) {
	eng := NewEngine(DefaultConfig(true, 0.70))
	evt := protocol.SensorEvent{EventID: "evt-guard-ip", SourceIP: "185.220.101.42"}

	dec := llm.Decision{
		Verdict:    protocol.VerdictMalicious,
		Confidence: 0.95,
		Severity:   protocol.SeverityHigh,
		Actions: []llm.ProposedAction{
			{Type: protocol.ActionBlockIP, Target: "127.0.0.1"},
			{Type: protocol.ActionBlockIP, Target: "10.0.0.1"},
			{Type: protocol.ActionBlockIP, Target: "10.0.0.10"},
			{Type: protocol.ActionBlockIP, Target: "185.220.101.42"},
		},
	}

	plan, _ := eng.Evaluate(evt, tools.EnrichedContext{}, dec)
	if len(plan.Actions) != 1 || plan.Actions[0].Target != "185.220.101.42" {
		t.Fatalf("expected only 185.220.101.42 to be blocked, got %+v", plan.Actions)
	}
}

func TestGuardrailsLowConfidenceDowngradesToAlertOnly(t *testing.T) {
	eng := NewEngine(DefaultConfig(true, 0.75))
	evt := protocol.SensorEvent{EventID: "evt-low-conf", SourceIP: "10.0.2.87"}

	dec := llm.Decision{
		Verdict:    protocol.VerdictSuspicious,
		Confidence: 0.55,
		Severity:   protocol.SeverityMedium,
		Actions: []llm.ProposedAction{
			{Type: protocol.ActionBlockIP, Target: "10.0.2.87", Reason: "possible scan"},
		},
	}

	plan, _ := eng.Evaluate(evt, tools.EnrichedContext{}, dec)
	if len(plan.Actions) != 1 || plan.Actions[0].Type != protocol.ActionAlertOnly {
		t.Fatalf("expected downgrade to alert_only, got %+v", plan.Actions)
	}
}

func TestGuardrailsAllowlistAdminOverride(t *testing.T) {
	eng := NewEngine(DefaultConfig(true, 0.70))
	evt := protocol.SensorEvent{
		EventID:  "evt-admin",
		SourceIP: "10.0.0.10",
		Metrics:  protocol.EventMetrics{FailedAttempts: 0},
	}
	enriched := tools.EnrichedContext{
		ThreatIntel: tools.ThreatIntelResult{IsAllowlist: true},
		ProcessTree: tools.ProcessTreeResult{AdminAuthorized: true},
	}
	dec := llm.Decision{
		Verdict:    protocol.VerdictMalicious,
		Confidence: 0.90,
		Severity:   protocol.SeverityHigh,
		Actions: []llm.ProposedAction{
			{Type: protocol.ActionBlockIP, Target: "10.0.0.10"},
		},
	}

	plan, _ := eng.Evaluate(evt, enriched, dec)
	if plan.Verdict != protocol.VerdictFalsePositive {
		t.Fatalf("expected verdict false_positive, got %s", plan.Verdict)
	}
	if len(plan.Actions) != 1 || plan.Actions[0].Type != protocol.ActionNoAction {
		t.Fatalf("expected single no_action, got %+v", plan.Actions)
	}
	if len(plan.GuardrailNotes) == 0 || !strings.Contains(plan.GuardrailNotes[0], "guardrail_override") {
		t.Fatalf("expected guardrail_override note, got %v", plan.GuardrailNotes)
	}
}

func TestGuardrailsFastPathDeduplicatesAlreadyExecutedActions(t *testing.T) {
	eng := NewEngine(DefaultConfig(true, 0.70))

	evt := protocol.SensorEvent{
		EventID:         "evt-fp-dedup",
		SourceIP:        "45.142.212.61",
		FastPathApplied: true,
		Process: &protocol.ProcessInfo{
			PID:        6390,
			PPID:       2104,
			Name:       "bash",
			ParentName: "nginx",
		},
		FastPathActions: []protocol.ActionResult{
			{ActionID: "fp-1-kill", Type: protocol.ActionKillProcess, Target: "bash", Verified: true},
			{ActionID: "fp-1-block", Type: protocol.ActionBlockIP, Target: "45.142.212.61", Verified: true},
		},
	}

	// Case A: LLM proposes only already-contained actions (even with generic target "child_process") -> emits no_action.
	decAllDup := llm.Decision{
		Verdict:    protocol.VerdictMalicious,
		Confidence: 0.96,
		Severity:   protocol.SeverityCritical,
		Actions: []llm.ProposedAction{
			{Type: protocol.ActionKillProcess, Target: "child_process", PID: 6390, ProcessName: "bash"},
			{Type: protocol.ActionBlockIP, Target: "45.142.212.61"},
		},
	}
	planA, _ := eng.Evaluate(evt, tools.EnrichedContext{}, decAllDup)
	if len(planA.Actions) != 1 || planA.Actions[0].Type != protocol.ActionNoAction {
		t.Fatalf("expected single no_action after fast-path dedup, got %+v", planA.Actions)
	}

	// Case B: LLM also proposes a secondary C2 IP not handled by Fast-Path -> secondary action preserved.
	decWithSecondary := llm.Decision{
		Verdict:    protocol.VerdictMalicious,
		Confidence: 0.96,
		Severity:   protocol.SeverityCritical,
		Actions: []llm.ProposedAction{
			{Type: protocol.ActionKillProcess, Target: "bash", PID: 6390, ProcessName: "bash"},
			{Type: protocol.ActionBlockIP, Target: "198.51.100.77", Reason: "Secondary C2 drop server"},
		},
	}
	planB, _ := eng.Evaluate(evt, tools.EnrichedContext{}, decWithSecondary)
	if len(planB.Actions) != 1 || planB.Actions[0].Type != protocol.ActionBlockIP || planB.Actions[0].Target != "198.51.100.77" {
		t.Fatalf("expected only secondary block_ip 198.51.100.77, got %+v", planB.Actions)
	}
}

func TestGuardrailsRepeatOffenderEscalatesAndProtectsAllowlist(t *testing.T) {
	eng := NewEngine(DefaultConfig(true, 0.70))

	// Non-allowlisted repeat offender with alert_only decision gets escalated to block_ip.
	evt := protocol.SensorEvent{
		EventID:  "evt-repeat-1",
		SourceIP: "185.220.101.42",
	}
	enriched := tools.EnrichedContext{
		ThreatIntel:     tools.ThreatIntelResult{IsAllowlist: false},
		IncidentHistory: tools.IncidentHistoryResult{PriorCountForIP: 2, PriorMaliciousForIP: 2, IsRepeatOffender: true},
	}
	dec := llm.Decision{
		Verdict:    protocol.VerdictSuspicious,
		Confidence: 0.65,
		Severity:   protocol.SeverityMedium,
		Actions: []llm.ProposedAction{
			{Type: protocol.ActionAlertOnly, Target: "185.220.101.42", Reason: "suspicious repeat"},
		},
	}
	plan, _ := eng.Evaluate(evt, enriched, dec)
	var hasBlock bool
	for _, a := range plan.Actions {
		if a.Type == protocol.ActionBlockIP && a.Target == "185.220.101.42" {
			hasBlock = true
		}
	}
	if !hasBlock {
		t.Fatalf("expected repeat offender escalation to enforce block_ip, got %+v (notes=%v)", plan.Actions, plan.GuardrailNotes)
	}

	// Protected/allowlisted IP must never be escalated even if IsRepeatOffender were set.
	evtProtected := protocol.SensorEvent{EventID: "evt-repeat-prot", SourceIP: "10.0.0.10"}
	planProt, _ := eng.Evaluate(evtProtected, enriched, dec)
	for _, a := range planProt.Actions {
		if a.Type == protocol.ActionBlockIP {
			t.Fatalf("protected IP 10.0.0.10 must never be blocked: %+v", planProt.Actions)
		}
	}
}

func TestGuardrailsMitreKillChainAdjacencyEscalation(t *testing.T) {
	eng := NewEngine(DefaultConfig(true, 0.70))

	evt := protocol.SensorEvent{
		EventID:  "evt-mitre-adj",
		SourceIP: "203.0.113.77",
	}
	enriched := tools.EnrichedContext{
		ThreatIntel: tools.ThreatIntelResult{IsAllowlist: false},
		IncidentHistory: tools.IncidentHistoryResult{
			RecentMitreTactics: []string{"Discovery"},
		},
	}
	dec := llm.Decision{
		Verdict:     protocol.VerdictMalicious,
		Confidence:  0.78,
		Severity:    protocol.SeverityMedium,
		MitreTactic: "Lateral Movement",
		Actions: []llm.ProposedAction{
			{Type: protocol.ActionBlockIP, Target: "203.0.113.77"},
		},
	}

	plan, _ := eng.Evaluate(evt, enriched, dec)
	if plan.Confidence < 0.92 {
		t.Fatalf("expected confidence boosted by +0.15 to >=0.93, got %.2f", plan.Confidence)
	}
	if plan.Severity != protocol.SeverityHigh {
		t.Fatalf("expected severity bumped medium->high, got %s", plan.Severity)
	}
	foundNote := false
	for _, n := range plan.GuardrailNotes {
		if strings.Contains(n, "mitre_chain_escalation") {
			foundNote = true
		}
	}
	if !foundNote {
		t.Fatalf("expected mitre_chain_escalation note, got %v", plan.GuardrailNotes)
	}

	// Non-adjacent tactic (e.g. Impact after Reconnaissance) should not escalate.
	nonAdj := dec
	nonAdj.MitreTactic = "Impact"
	enriched.IncidentHistory.RecentMitreTactics = []string{"Reconnaissance"}
	planNo, _ := eng.Evaluate(evt, enriched, nonAdj)
	if planNo.Confidence != 0.78 || planNo.Severity != protocol.SeverityMedium {
		t.Fatalf("unexpected escalation for non-adjacent tactics: conf=%.2f sev=%s", planNo.Confidence, planNo.Severity)
	}
}
