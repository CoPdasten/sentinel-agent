package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"sentinel-agent/go-orchestrator/internal/protocol"
	"sentinel-agent/go-orchestrator/internal/tools"
)

const DefaultModel = "qwen2.5-coder:7b"

// ProposedAction is a remediation action proposed by the LLM before guardrail filtering.
type ProposedAction struct {
	Type        string `json:"type"`
	Target      string `json:"target"`
	PID         int    `json:"pid"`
	ProcessName string `json:"process_name"`
	Reason      string `json:"reason"`
}

// Decision is the strict structured JSON output returned by the LLM analyzer.
type Decision struct {
	Verdict     string           `json:"verdict"`
	Confidence  float64          `json:"confidence"`
	Severity    string           `json:"severity"`
	MitreTactic string           `json:"mitre_tactic"`
	Reasoning   string           `json:"reasoning"`
	Actions     []ProposedAction `json:"actions"`
}

// Analyzer evaluates an enriched security event and returns a structured decision.
type Analyzer interface {
	Analyze(ctx context.Context, evt protocol.SensorEvent, enriched tools.EnrichedContext) (Decision, time.Duration, error)
}

// OllamaClient calls the local Ollama /api/chat endpoint with native JSON schema enforcement.
type OllamaClient struct {
	BaseURL    string
	Model      string
	HTTPClient *http.Client
}

// NewOllamaClient constructs an Ollama client with a tight local inference timeout.
func NewOllamaClient(baseURL, model string) *OllamaClient {
	if baseURL == "" {
		baseURL = "http://localhost:11434"
	}
	if model == "" {
		model = DefaultModel
	}
	return &OllamaClient{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Model:   model,
		HTTPClient: &http.Client{
			Timeout: 180 * time.Second,
		},
	}
}

// CheckHealth probes /api/tags to verify Ollama reachability and model availability.
func (c *OllamaClient) CheckHealth(ctx context.Context) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/api/tags", nil)
	if err != nil {
		return false, err
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("ollama /api/tags status %d", resp.StatusCode)
	}
	var payload struct {
		Models []struct {
			Name string `json:"name"`
		} `json:"models"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return false, err
	}
	for _, m := range payload.Models {
		if m.Name == c.Model || strings.HasPrefix(m.Name, c.Model+":") {
			return true, nil
		}
	}
	return false, nil
}

type chatRequest struct {
	Model     string         `json:"model"`
	Messages  []chatMessage  `json:"messages"`
	Stream    bool           `json:"stream"`
	KeepAlive string         `json:"keep_alive,omitempty"`
	Format    map[string]any `json:"format"`
	Options   map[string]any `json:"options"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatResponse struct {
	Message chatMessage `json:"message"`
	Error   string      `json:"error,omitempty"`
}

// Analyze sends the compact event and enriched context to Ollama and enforces strict schema parsing.
func (c *OllamaClient) Analyze(ctx context.Context, evt protocol.SensorEvent, enriched tools.EnrichedContext) (Decision, time.Duration, error) {
	start := time.Now()

	userJSON, err := buildCompactPromptPayload(evt, enriched)
	if err != nil {
		return Decision{}, time.Since(start), fmt.Errorf("marshal prompt payload: %w", err)
	}

	reqBody := chatRequest{
		Model:     c.Model,
		Stream:    false,
		KeepAlive: "10m",
		Messages: []chatMessage{
			{
				Role:    "system",
				Content: socSystemPrompt(),
			},
			{
				Role:    "user",
				Content: string(userJSON),
			},
		},
		Format: decisionJSONSchema(),
		Options: map[string]any{
			"temperature": 0.0,
			"num_ctx":     2048,
			"num_predict": 256,
		},
	}

	rawReq, err := json.Marshal(reqBody)
	if err != nil {
		return Decision{}, time.Since(start), fmt.Errorf("marshal ollama request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/chat", bytes.NewReader(rawReq))
	if err != nil {
		return Decision{}, time.Since(start), err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return Decision{}, time.Since(start), fmt.Errorf("ollama request failed: %w", err)
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return Decision{}, time.Since(start), fmt.Errorf("read ollama response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return Decision{}, time.Since(start), fmt.Errorf("ollama status %d: %s", resp.StatusCode, strings.TrimSpace(string(bodyBytes)))
	}

	var chatResp chatResponse
	if err := json.Unmarshal(bodyBytes, &chatResp); err != nil {
		return Decision{}, time.Since(start), fmt.Errorf("decode ollama envelope: %w", err)
	}
	if chatResp.Error != "" {
		return Decision{}, time.Since(start), fmt.Errorf("ollama error: %s", chatResp.Error)
	}

	dec, err := parseDecisionContent(chatResp.Message.Content)
	if err != nil {
		return Decision{}, time.Since(start), err
	}
	return dec, time.Since(start), nil
}

func socSystemPrompt() string {
	return "You are a senior SOC incident response engine. Classify the telemetry strictly using the JSON schema. " +
		"Keep reasoning concise (<= 20 words). " +
		"Return confidence as a decimal between 0.0 and 1.0 (for example 0.95, never 95). " +
		"Never recommend killing core system/service daemons (sshd, nginx, systemd, launchd, init, postgres, ollama). " +
		"When killing a malicious child process, target only the child PID and child process_name. " +
		"If event.fast_path_applied is true, primary containment was already performed by rust-sensor; focus on root-cause reasoning and only add new secondary actions if needed. " +
		"If threat_intel.is_allowlist is true and process_tree.admin_authorized is true with 0 failed_attempts, return verdict='false_positive' and action type='no_action'."
}

type compactProcess struct {
	PID        int    `json:"pid"`
	PPID       int    `json:"ppid"`
	Name       string `json:"name"`
	Cmdline    string `json:"cmdline"`
	User       string `json:"user"`
	ParentName string `json:"parent_name"`
}

type compactEvent struct {
	EventID         string                `json:"event_id"`
	EventType       string                `json:"event_type"`
	SourceIP        string                `json:"source_ip"`
	DestPort        uint16                `json:"dest_port"`
	TriageScore     int                   `json:"triage_score"`
	TriageReasons   []string              `json:"triage_reasons,omitempty"`
	FastPathApplied bool                  `json:"fast_path_applied"`
	Process         *compactProcess       `json:"process,omitempty"`
	Metrics         protocol.EventMetrics `json:"metrics"`
}

func buildCompactPromptPayload(evt protocol.SensorEvent, enriched tools.EnrichedContext) ([]byte, error) {
	ce := compactEvent{
		EventID:         evt.EventID,
		EventType:       evt.EventType,
		SourceIP:        evt.SourceIP,
		DestPort:        evt.DestPort,
		TriageScore:     evt.TriageScore,
		TriageReasons:   evt.TriageReasons,
		FastPathApplied: evt.FastPathApplied,
		Metrics:         evt.Metrics,
	}
	if evt.Process != nil {
		ce.Process = &compactProcess{
			PID:        evt.Process.PID,
			PPID:       evt.Process.PPID,
			Name:       evt.Process.Name,
			Cmdline:    evt.Process.Cmdline,
			User:       evt.Process.User,
			ParentName: evt.Process.ParentName,
		}
	}
	payload := struct {
		Event           compactEvent          `json:"event"`
		EnrichedContext tools.EnrichedContext `json:"enriched_context"`
	}{
		Event:           ce,
		EnrichedContext: enriched,
	}
	return json.Marshal(payload)
}

func parseDecisionContent(raw string) (Decision, error) {
	cleaned := strings.TrimSpace(raw)
	if strings.HasPrefix(cleaned, "```") {
		if idx := strings.IndexByte(cleaned, '\n'); idx >= 0 {
			cleaned = cleaned[idx+1:]
		}
		if end := strings.LastIndex(cleaned, "```"); end >= 0 {
			cleaned = cleaned[:end]
		}
		cleaned = strings.TrimSpace(cleaned)
	}

	var dec Decision
	if err := json.Unmarshal([]byte(cleaned), &dec); err != nil {
		return Decision{}, fmt.Errorf("parse structured decision JSON: %w", err)
	}
	if err := validateDecision(&dec); err != nil {
		return Decision{}, err
	}
	return dec, nil
}

func validateDecision(dec *Decision) error {
	switch dec.Verdict {
	case protocol.VerdictMalicious, protocol.VerdictSuspicious, protocol.VerdictFalsePositive:
	default:
		return fmt.Errorf("invalid verdict %q", dec.Verdict)
	}
	switch dec.Severity {
	case protocol.SeverityCritical, protocol.SeverityHigh, protocol.SeverityMedium, protocol.SeverityLow, protocol.SeverityInfo:
	default:
		return fmt.Errorf("invalid severity %q", dec.Severity)
	}
	// Normalize 0-100 percentage outputs (e.g. 95 -> 0.95) from local quantized models.
	if dec.Confidence > 1.0 && dec.Confidence <= 100.0 {
		dec.Confidence = dec.Confidence / 100.0
	}
	if dec.Confidence < 0.0 || dec.Confidence > 1.0 {
		return fmt.Errorf("confidence %.2f out of [0,1]", dec.Confidence)
	}
	if len(dec.Actions) == 0 {
		return errors.New("decision must include at least one action")
	}
	for _, a := range dec.Actions {
		switch a.Type {
		case protocol.ActionBlockIP, protocol.ActionKillProcess, protocol.ActionIsolateHost, protocol.ActionAlertOnly, protocol.ActionNoAction:
		default:
			return fmt.Errorf("invalid action type %q", a.Type)
		}
	}
	return nil
}

func decisionJSONSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"verdict", "confidence", "severity", "mitre_tactic", "reasoning", "actions"},
		"properties": map[string]any{
			"verdict": map[string]any{
				"type": "string",
				"enum": []string{protocol.VerdictMalicious, protocol.VerdictSuspicious, protocol.VerdictFalsePositive},
			},
			"confidence": map[string]any{
				"type":    "number",
				"minimum": 0.0,
				"maximum": 1.0,
			},
			"severity": map[string]any{
				"type": "string",
				"enum": []string{protocol.SeverityCritical, protocol.SeverityHigh, protocol.SeverityMedium, protocol.SeverityLow, protocol.SeverityInfo},
			},
			"mitre_tactic": map[string]any{"type": "string"},
			"reasoning":    map[string]any{"type": "string"},
			"actions": map[string]any{
				"type":     "array",
				"minItems": 1,
				"items": map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"required":             []string{"type", "target", "pid", "process_name", "reason"},
					"properties": map[string]any{
						"type": map[string]any{
							"type": "string",
							"enum": []string{protocol.ActionBlockIP, protocol.ActionKillProcess, protocol.ActionIsolateHost, protocol.ActionAlertOnly, protocol.ActionNoAction},
						},
						"target":       map[string]any{"type": "string"},
						"pid":          map[string]any{"type": "integer"},
						"process_name": map[string]any{"type": "string"},
						"reason":       map[string]any{"type": "string"},
					},
				},
			},
		},
	}
}

// RuleBasedMockAnalyzer is used only when --mock-llm is enabled or in deterministic tests.
type RuleBasedMockAnalyzer struct{}

// Analyze synthesizes deterministic structured SOC decisions from enriched telemetry.
func (RuleBasedMockAnalyzer) Analyze(_ context.Context, evt protocol.SensorEvent, enriched tools.EnrichedContext) (Decision, time.Duration, error) {
	start := time.Now()
	flags := enriched.ProcessTree.Flags

	if enriched.ThreatIntel.IsAllowlist && enriched.ProcessTree.AdminAuthorized && evt.Metrics.FailedAttempts == 0 {
		return Decision{
			Verdict:     protocol.VerdictFalsePositive,
			Confidence:  0.96,
			Severity:    protocol.SeverityInfo,
			MitreTactic: "None (Authorized Administration)",
			Reasoning:   "Allowlisted corp admin bastion executing authorized rsync backup with zero failed logins.",
			Actions: []ProposedAction{
				{
					Type:   protocol.ActionNoAction,
					Target: evt.SourceIP,
					Reason: "Authorized SRE maintenance activity",
				},
			},
		}, time.Since(start), nil
	}

	if slices.Contains(flags, "reverse_shell_cmdline") || slices.Contains(flags, "web_to_shell") {
		pid := 0
		procName := ""
		if evt.Process != nil {
			pid = evt.Process.PID
			procName = evt.Process.Name
		}
		return Decision{
			Verdict:     protocol.VerdictMalicious,
			Confidence:  0.98,
			Severity:    protocol.SeverityCritical,
			MitreTactic: "Execution / Command and Control",
			Reasoning:   "Web server spawned interactive reverse shell to known C2 endpoint.",
			Actions: []ProposedAction{
				{
					Type:        protocol.ActionKillProcess,
					Target:      procName,
					PID:         pid,
					ProcessName: procName,
					Reason:      "Terminate interactive reverse shell child process",
				},
				{
					Type:   protocol.ActionBlockIP,
					Target: evt.SourceIP,
					Reason: "Block outbound C2 IP",
				},
			},
		}, time.Since(start), nil
	}

	if slices.Contains(flags, "ssh_to_downloader") || evt.Metrics.FailedAttempts >= 10 {
		actions := []ProposedAction{
			{
				Type:   protocol.ActionBlockIP,
				Target: evt.SourceIP,
				Reason: "Block SSH brute-force and dropper host",
			},
		}
		if evt.Process != nil && evt.Process.PID > 1 {
			actions = append(actions, ProposedAction{
				Type:        protocol.ActionKillProcess,
				Target:      evt.Process.Name,
				PID:         evt.Process.PID,
				ProcessName: evt.Process.Name,
				Reason:      "Terminate post-compromise payload downloader",
			})
		}
		if slices.Contains(flags, "ssh_to_downloader") {
			return Decision{
				Verdict:     protocol.VerdictMalicious,
				Confidence:  0.95,
				Severity:    protocol.SeverityCritical,
				MitreTactic: "Credential Access / Execution",
				Reasoning:   "High-rate SSH brute-force succeeded and spawned curl payload pipe-to-shell.",
				Actions:     actions,
			}, time.Since(start), nil
		}
		return Decision{
			Verdict:     protocol.VerdictMalicious,
			Confidence:  0.85,
			Severity:    protocol.SeverityHigh,
			MitreTactic: "Credential Access",
			Reasoning:   "High-rate SSH password brute-force burst detected.",
			Actions:     actions,
		}, time.Since(start), nil
	}

	if evt.Process != nil {
		cmdLower := strings.ToLower(evt.Process.Cmdline)
		if (strings.Contains(cmdLower, "curl ") || strings.Contains(cmdLower, "wget ")) &&
			(strings.Contains(cmdLower, "| sh") || strings.Contains(cmdLower, "| bash") || strings.Contains(cmdLower, "drop")) {
			return Decision{
				Verdict:     protocol.VerdictMalicious,
				Confidence:  0.88,
				Severity:    protocol.SeverityHigh,
				MitreTactic: "Execution",
				Reasoning:   "Remote payload download piped to shell interpreter.",
				Actions: []ProposedAction{
					{
						Type:   protocol.ActionBlockIP,
						Target: evt.SourceIP,
						Reason: "Block payload staging IP",
					},
				},
			}, time.Since(start), nil
		}
	}

	if slices.Contains(flags, "port_scanner") || evt.Metrics.UniquePorts >= 100 {
		pid := 0
		procName := ""
		if evt.Process != nil {
			pid = evt.Process.PID
			procName = evt.Process.Name
		}
		return Decision{
			Verdict:     protocol.VerdictMalicious,
			Confidence:  0.91,
			Severity:    protocol.SeverityHigh,
			MitreTactic: "Discovery (Network Service Discovery)",
			Reasoning:   "Internal non-admin workstation executing high-rate SYN port scan.",
			Actions: []ProposedAction{
				{
					Type:        protocol.ActionKillProcess,
					Target:      procName,
					PID:         pid,
					ProcessName: procName,
					Reason:      "Stop unauthorized internal port scanner",
				},
				{
					Type:   protocol.ActionBlockIP,
					Target: evt.SourceIP,
					Reason: "Quarantine scanning internal workstation IP",
				},
			},
		}, time.Since(start), nil
	}

	return Decision{
		Verdict:     protocol.VerdictSuspicious,
		Confidence:  0.65,
		Severity:    protocol.SeverityMedium,
		MitreTactic: "Unknown",
		Reasoning:   "Anomalous telemetry requires analyst review.",
		Actions: []ProposedAction{
			{
				Type:   protocol.ActionAlertOnly,
				Target: evt.SourceIP,
				Reason: "Confidence below automated containment threshold",
			},
		},
	}, time.Since(start), nil
}
