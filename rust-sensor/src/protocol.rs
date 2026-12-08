use serde::{Deserialize, Serialize};

/// Wire frame 1: SensorEvent (rust-sensor -> go-orchestrator).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SensorEvent {
    pub event_id: String,
    pub timestamp_ns: i64,
    pub sensor_host: String,
    pub source: String,
    pub event_type: String,
    pub severity_hint: String,
    pub triage_score: i32,
    pub triage_reasons: Vec<String>,
    pub triage_latency_us: u64,
    pub source_ip: String,
    pub dest_ip: String,
    pub dest_port: u16,
    pub process: Option<ProcessInfo>,
    pub raw_summary: String,
    pub metrics: EventMetrics,
    #[serde(default)]
    pub fast_path_applied: bool,
    #[serde(default)]
    pub fast_path_actions: Vec<ActionResult>,
    #[serde(default)]
    pub fast_path_latency_us: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub exe: String,
    pub cmdline: String,
    pub user: String,
    pub parent_name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EventMetrics {
    pub failed_attempts: i32,
    pub window_seconds: i32,
    pub unique_ports: i32,
    pub packets_per_sec: i32,
}

/// Wire frame 2: ResponsePlan (go-orchestrator -> rust-sensor).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponsePlan {
    pub event_id: String,
    pub verdict: String,
    pub confidence: f64,
    pub severity: String,
    pub mitre_tactic: String,
    pub reasoning: String,
    pub actions: Vec<ResponseAction>,
    #[serde(default)]
    pub guardrail_notes: Vec<String>,
    pub latency: LatencyMetrics,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponseAction {
    pub action_id: String,
    #[serde(rename = "type")]
    pub action_type: String,
    pub target: String,
    pub pid: i32,
    pub process_name: String,
    pub reason: String,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LatencyMetrics {
    pub enrich_ms: f64,
    pub llm_ms: f64,
    pub guardrail_ms: f64,
    pub total_orchestrator_ms: f64,
}

/// Wire frame 3: ExecutionReport (rust-sensor -> go-orchestrator).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionReport {
    pub event_id: String,
    pub mode: String,
    pub results: Vec<ActionResult>,
    pub total_exec_latency_us: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionResult {
    pub action_id: String,
    #[serde(rename = "type")]
    pub action_type: String,
    pub target: String,
    pub status: String,
    pub detail: String,
    pub verified: bool,
    pub exec_latency_us: u64,
}
