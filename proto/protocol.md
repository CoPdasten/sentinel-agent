# Sentinel-Agent Wire Protocol (UDS NDJSON)

- **Transport:** Unix Domain Socket (`/tmp/sentinel.sock`, mode `0600`)
- **Framing:** Newline-delimited JSON (`\n`), UTF-8, single persistent connection per sensor batch or stream.
- **Exchange Cycle (3 frames per promoted event):**
  1. `rust-sensor` -> `go-orchestrator`: `SensorEvent` + `\n`
  2. `go-orchestrator` -> `rust-sensor`: `ResponsePlan` + `\n`
  3. `rust-sensor` -> `go-orchestrator`: `ExecutionReport` + `\n`

## 1. `SensorEvent` (Rust -> Go)

| Field | Type | Notes |
| --- | --- | --- |
| `event_id` | `string` | Unique event identifier |
| `timestamp_ns` | `int64` | Unix epoch nanoseconds |
| `sensor_host` | `string` | Sensor hostname |
| `source` | `string` | `auth_log` \| `net_flow` \| `proc_exec` |
| `event_type` | `string` | Normalized category (e.g. `ssh_brute_force_payload`, `reverse_shell`) |
| `severity_hint` | `string` | `low` \| `medium` \| `high` \| `critical` |
| `triage_score` | `int` | Sensor triage score (`0..100+`) |
| `triage_reasons` | `[]string` | Matched triage signals |
| `triage_latency_us` | `uint64` | Sensor triage duration in microseconds |
| `source_ip` | `string` | Source/peer IP |
| `dest_ip` | `string` | Destination IP |
| `dest_port` | `uint16` | Destination port |
| `process` | `ProcessInfo \| null` | `pid`, `ppid`, `name`, `exe`, `cmdline`, `user`, `parent_name` |
| `raw_summary` | `string` | Concise log/telemetry summary |
| `metrics` | `EventMetrics` | `failed_attempts`, `window_seconds`, `unique_ports`, `packets_per_sec` |
| `fast_path_applied` | `bool` | `true` when `triage_score >= 80` triggered reflex containment in `rust-sensor` |
| `fast_path_actions` | `[]ActionResult` | Reflex actions already executed & verified by `rust-sensor` |
| `fast_path_latency_us` | `uint64` | Fast-Path reflex execution duration in microseconds |

## 2. `ResponsePlan` (Go -> Rust)

| Field | Type | Notes |
| --- | --- | --- |
| `event_id` | `string` | Correlates with `SensorEvent.event_id` |
| `verdict` | `string` | `malicious` \| `suspicious` \| `false_positive` |
| `confidence` | `float64` | `0.0..1.0` |
| `severity` | `string` | `critical` \| `high` \| `medium` \| `low` \| `info` |
| `mitre_tactic` | `string` | e.g. `Credential Access / Execution` |
| `reasoning` | `string` | Concise rationale |
| `actions` | `[]ResponseAction` | Guardrail-approved actions |
| `guardrail_notes` | `[]string` | Overrides/blocks applied by guardrails |
| `latency` | `LatencyMetrics` | `enrich_ms`, `llm_ms`, `guardrail_ms`, `total_orchestrator_ms` |

### `ResponseAction`
`action_id` (`string`), `type` (`block_ip` | `kill_process` | `isolate_host` | `alert_only` | `no_action`), `target` (`string`), `pid` (`int`), `process_name` (`string`), `reason` (`string`), `dry_run` (`bool`).

## 3. `ExecutionReport` (Rust -> Go)

| Field | Type | Notes |
| --- | --- | --- |
| `event_id` | `string` | Correlates with `ResponsePlan.event_id` |
| `mode` | `string` | `simulation` \| `live` |
| `results` | `[]ActionResult` | `action_id`, `type`, `target`, `status`, `detail`, `verified`, `exec_latency_us` |
| `total_exec_latency_us` | `uint64` | Total execution + verification time in microseconds |
