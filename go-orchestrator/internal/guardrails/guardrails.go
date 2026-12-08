package guardrails

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sentinel-agent/go-orchestrator/internal/llm"
	"sentinel-agent/go-orchestrator/internal/protocol"
	"sentinel-agent/go-orchestrator/internal/tools"
)

// Config defines safety constraints enforced before any action reaches rust-sensor.
type Config struct {
	DryRun              bool
	MinActionConfidence float64
	ProtectedProcesses  map[string]struct{}
	ProtectedIPs        map[string]struct{}
}

// DefaultConfig returns production-safe defaults protecting core OS/service daemons and infra IPs.
func DefaultConfig(dryRun bool, minConfidence float64) Config {
	if minConfidence <= 0 {
		minConfidence = 0.70
	}
	return Config{
		DryRun:              dryRun,
		MinActionConfidence: minConfidence,
		ProtectedProcesses: setOf(
			"init", "systemd", "launchd", "kernel_task",
			"sshd", "nginx", "httpd", "apache2",
			"postgres", "mysqld", "dockerd", "containerd",
			"syslogd", "rsyslogd", "auditd", "cron", "crond",
			"windowserver", "loginwindow", "ollama",
			"sentinel-sensor", "sentinel-agent",
		),
		ProtectedIPs: setOf(
			"127.0.0.1", "::1", "0.0.0.0",
			"10.0.0.1", "10.0.0.2", "10.0.0.10", "10.0.0.20",
		),
	}
}

func setOf(items ...string) map[string]struct{} {
	m := make(map[string]struct{}, len(items))
	for _, item := range items {
		m[strings.ToLower(strings.TrimSpace(item))] = struct{}{}
	}
	return m
}

// Engine validates and filters LLM decisions into safe ResponsePlans.
type Engine struct {
	cfg Config
}

// NewEngine creates a guardrail Engine with the given safety configuration.
func NewEngine(cfg Config) *Engine {
	return &Engine{cfg: cfg}
}

// AddProtectedIP appends an allowlisted IP into the guardrail protected IP set.
func (c *Config) AddProtectedIP(ip string) {
	if addr, err := netip.ParseAddr(strings.TrimSpace(ip)); err == nil {
		c.ProtectedIPs[strings.ToLower(addr.String())] = struct{}{}
	}
}

// Evaluate enforces all safety rules against the LLM decision and telemetry context.
func (e *Engine) Evaluate(evt protocol.SensorEvent, enriched tools.EnrichedContext, dec llm.Decision) (protocol.ResponsePlan, time.Duration) {
	start := time.Now()
	notes := make([]string, 0, 4)

	verdict := dec.Verdict
	severity := dec.Severity
	confidence := dec.Confidence

	// Rule 1: Allowlisted admin bastion with authorized admin tool and zero auth failures -> force false_positive.
	if enriched.ThreatIntel.IsAllowlist && enriched.ProcessTree.AdminAuthorized && evt.Metrics.FailedAttempts == 0 {
		if verdict != protocol.VerdictFalsePositive {
			notes = append(notes, "guardrail_override: allowlisted admin bastion activity forced to false_positive")
		}
		verdict = protocol.VerdictFalsePositive
		severity = protocol.SeverityInfo
		plan := protocol.ResponsePlan{
			EventID:        evt.EventID,
			Verdict:        verdict,
			Confidence:     confidence,
			Severity:       severity,
			MitreTactic:    dec.MitreTactic,
			Reasoning:      dec.Reasoning,
			GuardrailNotes: notes,
			Actions: []protocol.ResponseAction{
				{
					ActionID: fmt.Sprintf("act-%s-1", evt.EventID),
					Type:     protocol.ActionNoAction,
					Target:   evt.SourceIP,
					Reason:   "Allowlisted admin bastion maintenance",
					DryRun:   e.cfg.DryRun,
				},
			},
		}
		return plan, time.Since(start)
	}

	// Rule 2: false_positive verdict must never trigger active containment.
	if verdict == protocol.VerdictFalsePositive {
		notes = append(notes, "false_positive verdict: stripped active containment")
		return protocol.ResponsePlan{
			EventID:        evt.EventID,
			Verdict:        verdict,
			Confidence:     confidence,
			Severity:       severity,
			MitreTactic:    dec.MitreTactic,
			Reasoning:      dec.Reasoning,
			GuardrailNotes: notes,
			Actions: []protocol.ResponseAction{
				{
					ActionID: fmt.Sprintf("act-%s-1", evt.EventID),
					Type:     protocol.ActionNoAction,
					Target:   evt.SourceIP,
					Reason:   "Classified as false positive",
					DryRun:   e.cfg.DryRun,
				},
			},
		}, time.Since(start)
	}

	// Rule 2b: MITRE Kill Chain adjacency escalation within 15 minutes for the same source IP.
	if !enriched.ThreatIntel.IsAllowlist && len(enriched.IncidentHistory.RecentMitreTactics) > 0 {
		if priorStage, curStage, ok := tools.IsAdjacentMitreTactic(enriched.IncidentHistory.RecentMitreTactics, dec.MitreTactic); ok {
			confidence += 0.15
			if confidence > 1.0 {
				confidence = 1.0
			}
			severity = bumpSeverity(severity)
			notes = append(notes, fmt.Sprintf("mitre_chain_escalation: adjacent tactic %q follows recent %q within 15m (confidence=%.2f, severity=%s)",
				curStage, priorStage, confidence, severity))
		}
	}

	approved := make([]protocol.ResponseAction, 0, len(dec.Actions))
	seen := make(map[string]struct{}, len(dec.Actions))
	skippedByFastPath := 0

	for _, prop := range dec.Actions {
		actType := prop.Type
		target := strings.TrimSpace(prop.Target)
		pid := prop.PID
		procName := strings.TrimSpace(prop.ProcessName)
		reason := prop.Reason

		// Rule 3: Low confidence downgrades destructive actions to alert_only.
		if isDestructive(actType) && confidence < e.cfg.MinActionConfidence {
			notes = append(notes, fmt.Sprintf("downgraded %s(%s) to alert_only: confidence %.2f < %.2f",
				actType, target, confidence, e.cfg.MinActionConfidence))
			actType = protocol.ActionAlertOnly
		}

		// Rule 4: Protect critical OS/service processes and PID <= 1 or self PID or protected parent PPID.
		if actType == protocol.ActionKillProcess {
			if blockedReason, blocked := e.checkProtectedProcess(evt, pid, procName, target); blocked {
				notes = append(notes, blockedReason)
				continue
			}
		}

		// Rule 5: Protect loopback, unspecified, link-local, and allowlisted infrastructure IPs.
		if actType == protocol.ActionBlockIP {
			if blockedReason, blocked := e.checkProtectedIP(target); blocked {
				notes = append(notes, blockedReason)
				continue
			}
		}

		// Rule 5b: Never re-execute containment actions already completed by rust-sensor Fast-Path.
		if evt.FastPathApplied && alreadyHandledByFastPath(evt, actType, target, pid, procName) {
			skippedByFastPath++
			notes = append(notes, fmt.Sprintf("fast_path_dedup: skipped duplicate %s(%s) already executed by rust-sensor", actType, target))
			continue
		}

		dedupKey := fmt.Sprintf("%s|%s|%d", actType, strings.ToLower(target), pid)
		if _, dup := seen[dedupKey]; dup {
			continue
		}
		seen[dedupKey] = struct{}{}

		approved = append(approved, protocol.ResponseAction{
			ActionID:    fmt.Sprintf("act-%s-%d", evt.EventID, len(approved)+1),
			Type:        actType,
			Target:      target,
			PID:         pid,
			ProcessName: procName,
			Reason:      reason,
			DryRun:      e.cfg.DryRun,
		})
	}

	// Rule 5c: Repeat-offender policy — escalate containment for non-allowlisted repeat malicious IPs.
	if enriched.IncidentHistory.IsRepeatOffender && !enriched.ThreatIntel.IsAllowlist {
		notes = append(notes, fmt.Sprintf("repeat_offender_detected: ip=%s prior_malicious=%d",
			evt.SourceIP, enriched.IncidentHistory.PriorMaliciousForIP))

		hasBlockIP := evt.FastPathApplied && alreadyHandledByFastPath(evt, protocol.ActionBlockIP, evt.SourceIP, 0, "")
		for _, a := range approved {
			if a.Type == protocol.ActionBlockIP && strings.EqualFold(a.Target, evt.SourceIP) {
				hasBlockIP = true
				break
			}
		}
		if !hasBlockIP && evt.SourceIP != "" {
			if _, blocked := e.checkProtectedIP(evt.SourceIP); !blocked {
				approved = append(approved, protocol.ResponseAction{
					ActionID: fmt.Sprintf("act-%s-%d", evt.EventID, len(approved)+1),
					Type:     protocol.ActionBlockIP,
					Target:   evt.SourceIP,
					Reason:   "Repeat offender IP escalated to automatic containment",
					DryRun:   e.cfg.DryRun,
				})
				notes = append(notes, "repeat_offender_escalated: enforced block_ip")
			}
		}
	}

	// Rule 6: If Fast-Path already handled everything, emit no_action; otherwise alert_only if safety stripped all actions.
	if len(approved) == 0 {
		if evt.FastPathApplied && skippedByFastPath > 0 {
			notes = append(notes, "fast_path_complete: no duplicate remediation emitted")
			approved = append(approved, protocol.ResponseAction{
				ActionID: fmt.Sprintf("act-%s-1", evt.EventID),
				Type:     protocol.ActionNoAction,
				Target:   evt.SourceIP,
				Reason:   "Already contained by rust-sensor Fast-Path; root-cause analysis complete",
				DryRun:   e.cfg.DryRun,
			})
		} else {
			notes = append(notes, "all proposed containment actions blocked by guardrails; emitted alert_only")
			approved = append(approved, protocol.ResponseAction{
				ActionID: fmt.Sprintf("act-%s-1", evt.EventID),
				Type:     protocol.ActionAlertOnly,
				Target:   evt.SourceIP,
				Reason:   "Manual SOC review required after guardrail intervention",
				DryRun:   e.cfg.DryRun,
			})
		}
	}

	return protocol.ResponsePlan{
		EventID:        evt.EventID,
		Verdict:        verdict,
		Confidence:     confidence,
		Severity:       severity,
		MitreTactic:    dec.MitreTactic,
		Reasoning:      dec.Reasoning,
		Actions:        approved,
		GuardrailNotes: notes,
	}, time.Since(start)
}

func bumpSeverity(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case protocol.SeverityInfo, protocol.SeverityLow:
		return protocol.SeverityMedium
	case protocol.SeverityMedium:
		return protocol.SeverityHigh
	case protocol.SeverityHigh, protocol.SeverityCritical:
		return protocol.SeverityCritical
	default:
		return protocol.SeverityHigh
	}
}

func alreadyHandledByFastPath(evt protocol.SensorEvent, actType, target string, pid int, procName string) bool {
	for _, r := range evt.FastPathActions {
		if !r.Verified || r.Type != actType {
			continue
		}
		switch actType {
		case protocol.ActionBlockIP:
			if strings.EqualFold(r.Target, target) {
				return true
			}
		case protocol.ActionKillProcess:
			if (evt.Process != nil && pid > 0 && pid == evt.Process.PID) ||
				(procName != "" && strings.EqualFold(r.Target, procName)) ||
				(target != "" && strings.EqualFold(r.Target, target)) {
				return true
			}
		}
	}
	return false
}

func isDestructive(actionType string) bool {
	return actionType == protocol.ActionBlockIP ||
		actionType == protocol.ActionKillProcess ||
		actionType == protocol.ActionIsolateHost
}

func (e *Engine) checkProtectedProcess(evt protocol.SensorEvent, pid int, procName, target string) (string, bool) {
	if pid <= 1 {
		return fmt.Sprintf("blocked kill_process: invalid or kernel/init PID %d", pid), true
	}
	if pid == os.Getpid() {
		return fmt.Sprintf("blocked kill_process: cannot terminate orchestrator PID %d", pid), true
	}

	candidates := []string{procName, target}
	for _, raw := range candidates {
		base := strings.ToLower(filepath.Base(strings.TrimSpace(raw)))
		if base == "." || base == "" {
			continue
		}
		if _, ok := e.cfg.ProtectedProcesses[base]; ok {
			return fmt.Sprintf("blocked kill_process: %q is a protected critical process", base), true
		}
	}

	// Cross-check if LLM mistakenly targeted the parent service daemon PID (e.g. nginx/sshd PPID).
	if evt.Process != nil && pid == evt.Process.PPID {
		parentBase := strings.ToLower(filepath.Base(strings.TrimSpace(evt.Process.ParentName)))
		if _, ok := e.cfg.ProtectedProcesses[parentBase]; ok {
			return fmt.Sprintf("blocked kill_process: PID %d belongs to protected parent process %q", pid, parentBase), true
		}
	}

	return "", false
}

func (e *Engine) checkProtectedIP(target string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(target))
	if err != nil {
		return fmt.Sprintf("blocked block_ip: invalid IP %q", target), true
	}
	canon := strings.ToLower(addr.String())
	if _, ok := e.cfg.ProtectedIPs[canon]; ok {
		return fmt.Sprintf("blocked block_ip: %s is in protected IP allowlist", canon), true
	}
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsMulticast() {
		return fmt.Sprintf("blocked block_ip: %s is loopback/unspecified/link-local", canon), true
	}
	return "", false
}
