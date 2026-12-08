# sentinel-agent

High-performance, low-latency **AI Cyber Incident Response (IR)** platform combining **Rust** for zero-copy telemetry ingestion & sub-millisecond reflex containment with **Go** for concurrent enrichment, structured LLM reasoning (`qwen2.5-coder:7b` / OpenRouter / vLLM), strict safety guardrails, persistent SQLite audit logging, and an isolated **Red Team simulator** for continuous Purple Team validation.

> **Zero Python in Core Runtime:** `rust-sensor`, `go-orchestrator`, and `red-simulator` run purely as native Rust and Go binaries with zero GIL or interpreter overhead.

---

## Architecture

```mermaid
flowchart LR
    subgraph "Blue Team Edge (rust-sensor)"
        L["System Logs (auth.log / macOS Unified Log)"] --> T["Zero-Copy Triage (Cow&lt;'a, str&gt;)"]
        T -->|"Noise Dropped"| D["Drop"]
        T -->|"score &gt;= 80"| FP["Fast-Path Containment (pfctl / nftables / iptables)"]
        T -->|"Promoted Event"| UDS["UDS NDJSON (/tmp/sentinel.sock)"]
        FP --> UDS
        EX["Safe Executor + TTL Unban"] --> OS["OS Kernel / Simulation"]
    end

    subgraph "Blue Team Brain (go-orchestrator)"
        UDS -->|"Frame 1: SensorEvent"| SRV["UDS Server"]
        SRV -->|"Parallel Goroutines"| CTX["ContextCollector (ThreatIntel + History + ProcTree)"]
        CTX --> LLM["Ollama (qwen2.5-coder:7b) / OpenRouter / vLLM"]
        LLM --> GRD["Guardrails + MITRE Escalation + Approval Gate"]
        GRD -->|"Frame 2: ResponsePlan"| UDS
        SRV --> DB["SQLite Audit (WAL + repeat_offenders + pending_approvals)"]
        SRV --> NTF["Async Notifier (Discord / Slack / Telegram)"]
        SRV --> MET["/metrics (Prometheus) &amp; /healthz"]
    end

    UDS -->|"Frame 3: ExecutionReport"| SRV

    subgraph "Isolated Red Team (red-simulator)"
        RED["MITRE ATT&amp;CK 3-Tier Campaigns"] -->|"Inject Logs / UDS"| L
        DB -->|"Read-Only (?mode=ro)"| SC["Purple Team Scorecard"]
    end
```

### Core Triad & Repository Layout

| Directory | Language | Responsibility |
| --- | --- | --- |
| `rust-sensor/` | Rust (Tokio) | Zero-copy `Cow<'a, str>` triage (`< 50 µs`), live `auth.log` + `/usr/bin/log stream` tailing (`tailer.rs`), sub-ms Fast-Path containment, OS adapters (`nftables` / `iptables` / `pfctl`), TTL auto-unban (`unban.rs`). |
| `go-orchestrator/` | Go 1.26 | UDS NDJSON server, parallel `goroutine` enrichment (`internal/tools`), strict JSON Schema LLM clients (`internal/llm`), double-layered guardrails & MITRE Kill Chain adjacency escalation (`internal/guardrails`), SQLite WAL audit & approval store (`internal/storage`), async webhooks (`internal/notify`), Prometheus `/metrics` & `/healthz` (`internal/metrics`), `audit` CLI. |
| `red-simulator/` | Go 1.26 | Standalone module (`sentinel-agent/red-simulator`) with zero imports from Blue Team packages; injects 3-tier MITRE ATT&CK chains + benign control traffic and scores Blue Team via `?mode=ro` SQLite queries. |
| `proto/` | Spec | 3-frame NDJSON over Unix Domain Socket wire contract (`protocol.md`). |
| `testdata/` | JSON | 4 deterministic regression scenarios (`01_` .. `04_`) covering SSH brute-force + payload, nginx reverse shell, internal SYN scan, and allowlisted admin false positive. |
| `scripts/` | Bash | End-to-end demo (`run_demo.sh`) and isolated 15s TTL live stress test (`stress_test.sh`). |
| `deploy/` | Systemd / Launchd | Production service unit templates (`systemd/`, `launchd/`) and OS-detecting `install.sh`. |

---

## Security & Guardrail Guarantees

- **Protected Processes (Self-Lockout Prevention):** `pid <= 1`, `init`, `systemd`, `launchd`, `kernel_task`, `sshd`, `nginx`, `httpd`, `apache2`, `postgres`, `mysqld`, `dockerd`, `containerd`, `syslogd`, `rsyslogd`, `auditd`, `cron`, `crond`, `windowserver`, `loginwindow`, `ollama`, `sentinel-agent`, `sentinel-sensor`, and the parent `PPID` of any protected daemon are blocked on both the Go guardrail engine and the Rust sensor executor.
- **Protected IPs:** Loopback (`127.0.0.0/8`, `::1`), unspecified (`0.0.0.0`), link-local (`169.254.0.0/16`, `fe80::/10`), core infra (`10.0.0.1`, `10.0.0.2`, `10.0.0.10`, `10.0.0.20`), and dynamic SQLite `allowlist` entries cannot be blocked.
- **Safe Defaults:** Both `sentinel-agent` (`--dry-run=true`) and `sentinel-sensor` (`--enforce simulation`, requiring explicit `--live-enforce` for OS firewall/kill calls) fail safe by default.
- **Confidence Normalization & Approval Gate:** Quantized LLM confidence values (`0–100`) are normalized to `0.0–1.0`. Actions below `--min-confidence` (`0.70`) downgrade to `alert_only`. With `--approval-mode=true`, non-Fast-Path malicious actions below `--approval-threshold` (`0.90`) queue into `pending_approvals` and emit `Analist Onayı Bekleniyor (ID: #...)` alerts.
- **MITRE Kill Chain Escalation:** Adjacent MITRE ATT&CK stages from the same non-allowlisted IP within 15 minutes automatically boost confidence by `+0.15` and elevate severity (`mitre_chain_escalation`).

---

## Quick Start

### Prerequisites
- Go `1.24+` (built & tested on Go `1.26.0` / `1.27.2`)
- Rust stable toolchain (`rustc` + `cargo`)
- Optional for live local inference: [Ollama](https://ollama.com/) with `qwen2.5-coder:7b` (`ollama serve && ollama pull qwen2.5-coder:7b`)

### 1. Run the 4-Scenario UDS Demo

```bash
# Offline deterministic UDS validation (--mock-llm)
./scripts/run_demo.sh --mock-llm

# Live inference against local Ollama (qwen2.5-coder:7b)
./scripts/run_demo.sh
```

### 2. Run the Automated Live Stress + 15s TTL Unban Test

```bash
./scripts/stress_test.sh --ttl 15
```

### 3. Run Isolated Red Team vs. Blue Team (Purple Team Exercise)

```bash
# Build all three binaries
(cd go-orchestrator && go build -o bin/sentinel-agent ./cmd/agent)
(cd rust-sensor && cargo build --release)
(cd red-simulator && go build -o bin/red-simulator .)

# Terminal 1: Blue Team Orchestrator (with Analyst Approval Mode)
./go-orchestrator/bin/sentinel-agent \
  --socket /tmp/sentinel.sock \
  --db ./data/sentinel_audit.db \
  --metrics-addr 127.0.0.1:9109 \
  --approval-mode=true \
  --approval-threshold=0.90 \
  --dry-run=true

# Terminal 2: Blue Team Sensor (live log tailer + 1h TTL unban)
: > /tmp/sentinel_live_auth.log
./rust-sensor/target/release/sentinel-sensor \
  --socket /tmp/sentinel.sock \
  --tail-file /tmp/sentinel_live_auth.log \
  --ban-ttl-sec 3600 \
  --ban-state /tmp/sentinel_active_bans.json

# Terminal 3: Isolated Red Team Simulator & Scorecard
./red-simulator/bin/red-simulator \
  --target-log /tmp/sentinel_live_auth.log \
  --db ./data/sentinel_audit.db
```

---

## CLI Reference

### `sentinel-agent` (Go Orchestrator)
- `--socket /tmp/sentinel.sock` — UDS socket path (`0600`)
- `--db ./data/sentinel_audit.db` — SQLite WAL audit database
- `--retention-days 30` — Prune records older than `N` days on startup (`0` disables)
- `--llm-provider ollama|openrouter|vllm|openai` — Inference backend (`--model`, `--llm-url`, `--api-key`)
- `--metrics-addr 127.0.0.1:9109` — Prometheus `/metrics` & JSON `/healthz` address (empty disables)
- `--approval-mode` / `--approval-threshold 0.90` — Hold medium/high-confidence destructive actions for analyst approval
- `--discord-webhook`, `--slack-webhook`, `--telegram-bot-token`, `--telegram-chat-id`, `--notify-min-severity critical`
- `--mock-llm` — Deterministic rule-based analyzer for offline testing

### `sentinel-agent audit` Subcommands

```bash
sentinel-agent audit summary --db ./data/sentinel_audit.db --limit 10 [--json]
sentinel-agent audit repeat-offenders --db ./data/sentinel_audit.db --min-malicious 1
sentinel-agent audit prune --db ./data/sentinel_audit.db --days 30
sentinel-agent audit allowlist list|add|remove --db ./data/sentinel_audit.db [--ip IP --label TEXT]
sentinel-agent audit pending --db ./data/sentinel_audit.db [--status pending|approved|rejected|all]
sentinel-agent audit approve --id 1 --db ./data/sentinel_audit.db
sentinel-agent audit reject --id 2 --db ./data/sentinel_audit.db
```

### `sentinel-sensor` (Rust Sensor)
- `--testdata ../testdata` or `--scenario <file.json>` — Replay test scenarios
- `--live` — Auto-select live log stream (macOS `/usr/bin/log stream` NDJSON or Linux `/var/log/auth.log`)
- `--tail-file <path> [--from-start]` — Live syslog/auth.log tailer with rotation/truncation recovery
- `--macos-log [--predicate <expr>]` — Explicit macOS Unified Log streaming
- `--enforce simulation|auto|nftables|iptables|pfctl` + `--live-enforce` — Enforcement backend (requires `--live-enforce` to mutate OS state)
- `--ban-ttl-sec 3600` & `--ban-state /tmp/sentinel_active_bans.json` — Persistent TTL auto-unban

---

## Observed Benchmarks & Purple Team Scorecard

### Live Benchmark (`qwen2.5-coder:7b` on local Intel macOS + Compact Prompt)

| Scenario | Rust Triage | Rust Fast-Path | Go Enrich | LLM (`qwen2.5-coder:7b`) | Guardrail | Verdict & Action |
| --- | --- | --- | --- | --- | --- | --- |
| `01_ssh_bruteforce_payload` | `1 µs` | `19 µs` (`kill curl` + `block_ip`) | `0.32 ms` | `53.66 s` (cold load) | `0.04 ms` | `malicious` (`0.98`) → Fast-Path contained, Go deduplicated |
| `02_web_reverse_shell` | `1 µs` | `11 µs` (`kill bash` + `block_ip`) | `0.75 ms` | `37.50 s` | `0.01 ms` | `malicious` (`0.98`) → Fast-Path contained, `nginx` protected |
| `03_internal_syn_port_scan` | `8 µs` | `23 µs` (`kill nmap` + `block_ip`) | `0.26 ms` | `39.18 s` | `0.01 ms` | `malicious` (`0.98`) → Fast-Path contained |
| `04_legitimate_admin_false_positive` | `1 µs` | Skipped (`score=35`) | `0.37 ms` | `44.83 s` | `0.00 ms` | `false_positive` (`0.95`) → `no_action` |

### Purple Team Scorecard (`red-simulator` vs. `--approval-mode=true`)

```text
==================== PURPLE TEAM SCORECARD ====================
  Detection Rate        : 6/6 (100.0%)
  Fast-Path Reflex Rate : 2/2 (100.0%)
  False Positive Acc.   : 1/1 (100.0%)
  MITRE Chain Escalated : 1
  Pending Approvals     : 2
===============================================================
```

---

## Deployment

Install binaries to `/usr/local/bin` and configure `systemd` (Linux with `CAP_NET_ADMIN CAP_KILL`) or `launchd` (macOS):

```bash
# Preview installation commands
./deploy/install.sh --dry-run

# Install binaries and register services
sudo ./deploy/install.sh   # Linux (systemd)
./deploy/install.sh        # macOS (launchd)
```

---

## License

Licensed under the [MIT License](LICENSE).
