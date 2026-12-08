package protocol

// Wire constants shared with rust-sensor over /tmp/sentinel.sock.
const (
	VerdictMalicious     = "malicious"
	VerdictSuspicious    = "suspicious"
	VerdictFalsePositive = "false_positive"

	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityInfo     = "info"

	ActionBlockIP     = "block_ip"
	ActionKillProcess = "kill_process"
	ActionIsolateHost = "isolate_host"
	ActionAlertOnly   = "alert_only"
	ActionNoAction    = "no_action"
)

// SensorEvent is sent from rust-sensor to go-orchestrator as frame 1.
type SensorEvent struct {
	EventID         string       `json:"event_id"`
	TimestampNs     int64        `json:"timestamp_ns"`
	SensorHost      string       `json:"sensor_host"`
	Source          string       `json:"source"`
	EventType       string       `json:"event_type"`
	SeverityHint    string       `json:"severity_hint"`
	TriageScore     int          `json:"triage_score"`
	TriageReasons   []string     `json:"triage_reasons"`
	TriageLatencyUs uint64       `json:"triage_latency_us"`
	SourceIP        string       `json:"source_ip"`
	DestIP          string       `json:"dest_ip"`
	DestPort        uint16       `json:"dest_port"`
	Process         *ProcessInfo `json:"process"`
	RawSummary        string         `json:"raw_summary"`
	Metrics           EventMetrics   `json:"metrics"`
	FastPathApplied   bool           `json:"fast_path_applied,omitempty"`
	FastPathActions   []ActionResult `json:"fast_path_actions,omitempty"`
	FastPathLatencyUs uint64         `json:"fast_path_latency_us,omitempty"`
}

// ProcessInfo describes process and parent lineage captured by the sensor.
type ProcessInfo struct {
	PID        int    `json:"pid"`
	PPID       int    `json:"ppid"`
	Name       string `json:"name"`
	Exe        string `json:"exe"`
	Cmdline    string `json:"cmdline"`
	User       string `json:"user"`
	ParentName string `json:"parent_name"`
}

// EventMetrics captures burst/scan counters computed at sensor triage.
type EventMetrics struct {
	FailedAttempts int `json:"failed_attempts"`
	WindowSeconds  int `json:"window_seconds"`
	UniquePorts    int `json:"unique_ports"`
	PacketsPerSec  int `json:"packets_per_sec"`
}

// ResponsePlan is returned from go-orchestrator to rust-sensor as frame 2.
type ResponsePlan struct {
	EventID        string           `json:"event_id"`
	Verdict        string           `json:"verdict"`
	Confidence     float64          `json:"confidence"`
	Severity       string           `json:"severity"`
	MitreTactic    string           `json:"mitre_tactic"`
	Reasoning      string           `json:"reasoning"`
	Actions        []ResponseAction `json:"actions"`
	GuardrailNotes []string         `json:"guardrail_notes"`
	Latency        LatencyMetrics   `json:"latency"`
}

// ResponseAction represents a guardrail-approved remediation or audit step.
type ResponseAction struct {
	ActionID    string `json:"action_id"`
	Type        string `json:"type"`
	Target      string `json:"target"`
	PID         int    `json:"pid"`
	ProcessName string `json:"process_name"`
	Reason      string `json:"reason"`
	DryRun      bool   `json:"dry_run"`
}

// LatencyMetrics tracks orchestrator stage timings in milliseconds.
type LatencyMetrics struct {
	EnrichMs            float64 `json:"enrich_ms"`
	LLMMs               float64 `json:"llm_ms"`
	GuardrailMs         float64 `json:"guardrail_ms"`
	TotalOrchestratorMs float64 `json:"total_orchestrator_ms"`
}

// ExecutionReport is sent from rust-sensor back to go-orchestrator as frame 3.
type ExecutionReport struct {
	EventID            string         `json:"event_id"`
	Mode               string         `json:"mode"`
	Results            []ActionResult `json:"results"`
	TotalExecLatencyUs uint64         `json:"total_exec_latency_us"`
}

// ActionResult reports execution and verification outcome for a single action.
type ActionResult struct {
	ActionID      string `json:"action_id"`
	Type          string `json:"type"`
	Target        string `json:"target"`
	Status        string `json:"status"`
	Detail        string `json:"detail"`
	Verified      bool   `json:"verified"`
	ExecLatencyUs uint64 `json:"exec_latency_us"`
}
