mod client;
mod executor;
mod protocol;
mod tailer;
mod triage;
mod unban;

use std::env;
use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, watch};

use client::SensorClient;
use executor::{system_runner, EnforcementBackend, Executor};
use protocol::{ExecutionReport, ResponsePlan, SensorEvent};
use tailer::{spawn_tailer, LogSource, TailEvent, DEFAULT_MACOS_PREDICATE};
use triage::{triage_record, RawScenario};
use unban::BanManager;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut socket_path = "/tmp/sentinel.sock".to_owned();
    let mut testdata_dir = PathBuf::from("../testdata");
    let mut single_scenario: Option<PathBuf> = None;
    let mut tail_file: Option<PathBuf> = None;
    let mut from_start = false;
    let mut macos_log = false;
    let mut live_auto = false;
    let mut predicate = DEFAULT_MACOS_PREDICATE.to_owned();
    let mut max_events: Option<usize> = None;
    let mut enforce_arg = "simulation".to_owned();
    let mut live_enforce = false;
    let mut ban_ttl_sec: u64 = 3600;
    let mut ban_state_path = PathBuf::from("/tmp/sentinel_active_bans.json");

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => {
                socket_path = args.next().ok_or("missing value for --socket")?;
            }
            "--testdata" => {
                testdata_dir = PathBuf::from(args.next().ok_or("missing value for --testdata")?);
            }
            "--scenario" => {
                single_scenario =
                    Some(PathBuf::from(args.next().ok_or("missing value for --scenario")?));
            }
            "--tail-file" => {
                tail_file = Some(PathBuf::from(
                    args.next().ok_or("missing value for --tail-file")?,
                ));
            }
            "--from-start" => {
                from_start = true;
            }
            "--macos-log" => {
                macos_log = true;
            }
            "--live" => {
                live_auto = true;
            }
            "--predicate" => {
                predicate = args.next().ok_or("missing value for --predicate")?;
            }
            "--max-events" => {
                let raw = args.next().ok_or("missing value for --max-events")?;
                max_events = Some(raw.parse::<usize>()?);
            }
            "--enforce" => {
                enforce_arg = args.next().ok_or("missing value for --enforce")?;
            }
            "--live-enforce" => {
                live_enforce = true;
            }
            "--ban-ttl-sec" => {
                let raw = args.next().ok_or("missing value for --ban-ttl-sec")?;
                ban_ttl_sec = raw.parse::<u64>()?;
            }
            "--ban-state" => {
                ban_state_path = PathBuf::from(
                    args.next().ok_or("missing value for --ban-state")?,
                );
            }
            other => {
                return Err(format!("unknown argument: {}", other).into());
            }
        }
    }

    let backend = EnforcementBackend::from_str_arg(&enforce_arg)?;
    if backend != EnforcementBackend::Simulation && !live_enforce {
        eprintln!(
            "[WARN] --enforce={} passed without --live-enforce; keeping safe simulation mode.",
            enforce_arg
        );
    }

    let host = env::var("HOSTNAME").unwrap_or_else(|_| "macos-local-sensor".to_owned());
    let mut client = SensorClient::connect(&socket_path).await?;
    let mut executor = Executor::with_backend(backend, live_enforce);

    let ban_mgr = Arc::new(BanManager::load_or_new(
        ban_state_path,
        Duration::from_secs(ban_ttl_sec.max(1)),
        backend,
        live_enforce,
        system_runner(),
    ));
    executor.set_ban_manager(ban_mgr.clone());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let unban_handle = ban_mgr.spawn_unban_loop(Duration::from_secs(1), shutdown_rx);

    let run_result = if let Some(source) =
        resolve_live_source(tail_file, from_start, macos_log, live_auto, predicate)
    {
        run_live_tailer(&socket_path, source, host, &mut client, &mut executor, max_events).await
    } else {
        run_scenario_replay(
            &socket_path,
            testdata_dir,
            single_scenario,
            &host,
            &mut client,
            &mut executor,
        )
        .await
    };

    let _ = shutdown_tx.send(true);
    let _ = unban_handle.await;
    run_result
}

fn resolve_live_source(
    tail_file: Option<PathBuf>,
    from_start: bool,
    macos_log: bool,
    live_auto: bool,
    predicate: String,
) -> Option<LogSource> {
    if let Some(path) = tail_file {
        return Some(LogSource::AuthLogFile { path, from_start });
    }
    if macos_log {
        return Some(LogSource::MacOsUnifiedLog { predicate });
    }
    if live_auto {
        if cfg!(target_os = "macos") {
            return Some(LogSource::MacOsUnifiedLog { predicate });
        }
        return Some(LogSource::AuthLogFile {
            path: PathBuf::from("/var/log/auth.log"),
            from_start,
        });
    }
    None
}

async fn run_live_tailer(
    socket_path: &str,
    source: LogSource,
    host: String,
    client: &mut SensorClient,
    executor: &mut Executor,
    max_events: Option<usize>,
) -> Result<(), Box<dyn Error>> {
    println!("=== Sentinel Rust Sensor LIVE Tailer -> UDS ({}) ===", socket_path);
    match &source {
        LogSource::AuthLogFile { path, from_start } => {
            println!("Source: auth_log file={} (from_start={})", path.display(), from_start);
        }
        LogSource::MacOsUnifiedLog { predicate } => {
            println!("Source: macOS Unified Log (/usr/bin/log stream) predicate={}", predicate);
        }
    }
    let _ = std::io::stdout().flush();

    let (tx, mut rx) = mpsc::channel::<TailEvent>(256);
    let tail_handle = spawn_tailer(source, host, tx);

    let mut total_lines = 0usize;
    let mut dropped_noise = 0usize;
    let mut promoted_events = 0usize;

    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    loop {
        tokio::select! {
            _ = &mut ctrl_c => {
                println!("\n[SIGNAL] Ctrl+C received, stopping live tailer...");
                break;
            }
            maybe_item = rx.recv() => {
                match maybe_item {
                    Some(TailEvent::DroppedNoise) => {
                        total_lines += 1;
                        dropped_noise += 1;
                    }
                    Some(TailEvent::Promoted(mut evt)) => {
                        total_lines += 1;
                        promoted_events += 1;
                        let (plan, report, rtt_ms) = client.send_and_execute(&mut evt, executor).await?;
                        print_promoted_outcome(&evt, &plan, &report, rtt_ms);
                        if let Some(limit) = max_events {
                            if promoted_events >= limit {
                                println!("\n[LIMIT] Reached --max-events={}, stopping.", limit);
                                break;
                            }
                        }
                    }
                    None => {
                        println!("\n[EOF] Log stream closed.");
                        break;
                    }
                }
            }
        }
    }

    drop(rx);
    match tokio::time::timeout(std::time::Duration::from_secs(2), tail_handle).await {
        Ok(Ok(Err(e))) => eprintln!("[WARN] Tailer task ended with error: {}", e),
        Err(_) => eprintln!("[WARN] Tailer shutdown timed out"),
        _ => {}
    }

    println!(
        "\nSummary: total_lines={} dropped_noise={} promoted_events={}",
        total_lines, dropped_noise, promoted_events
    );
    Ok(())
}

async fn run_scenario_replay(
    socket_path: &str,
    testdata_dir: PathBuf,
    single_scenario: Option<PathBuf>,
    host: &str,
    client: &mut SensorClient,
    executor: &mut Executor,
) -> Result<(), Box<dyn Error>> {
    let mut files: Vec<PathBuf> = if let Some(path) = single_scenario {
        vec![path]
    } else {
        let mut list = Vec::new();
        for entry in fs::read_dir(&testdata_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json") {
                list.push(path);
            }
        }
        list.sort();
        list
    };

    if files.is_empty() {
        return Err(format!("no scenario JSON files found in {}", testdata_dir.display()).into());
    }

    println!("=== Sentinel Rust Sensor -> UDS ({}) ===", socket_path);

    let mut total_records = 0usize;
    let mut dropped_noise = 0usize;
    let mut promoted_events = 0usize;

    for path in files.drain(..) {
        let raw_json = fs::read_to_string(&path)?;
        let scenario: RawScenario<'_> = serde_json::from_str(&raw_json)?;

        println!(
            "\n[Scenario] {} (expected={})",
            scenario.scenario_id, scenario.expected_verdict
        );

        for rec in &scenario.records {
            total_records += 1;
            let Some(mut evt) = triage_record(rec, host) else {
                dropped_noise += 1;
                println!(
                    "  - [TRIAGE DROP] id={} type={} (noise filtered)",
                    rec.event_id, rec.event_type
                );
                continue;
            };

            promoted_events += 1;
            let (plan, report, rtt_ms) = client.send_and_execute(&mut evt, executor).await?;
            print_promoted_outcome(&evt, &plan, &report, rtt_ms);
        }
    }

    println!(
        "\nSummary: total_records={} dropped_noise={} promoted_events={}",
        total_records, dropped_noise, promoted_events
    );
    Ok(())
}

fn print_promoted_outcome(
    evt: &SensorEvent,
    plan: &ResponsePlan,
    report: &ExecutionReport,
    rtt_ms: f64,
) {
    println!(
        "  + [PROMOTED] id={} src={} ip={} triage={}us score={} -> verdict={} conf={:.2} orch={:.2}ms (enrich={:.2} llm={:.2} guard={:.2}) exec={}us rtt={:.2}ms",
        evt.event_id,
        evt.source,
        evt.source_ip,
        evt.triage_latency_us,
        evt.triage_score,
        plan.verdict,
        plan.confidence,
        plan.latency.total_orchestrator_ms,
        plan.latency.enrich_ms,
        plan.latency.llm_ms,
        plan.latency.guardrail_ms,
        report.total_exec_latency_us,
        rtt_ms
    );
    if evt.fast_path_applied {
        println!(
            "      [FAST-PATH] latency={}us actions={}",
            evt.fast_path_latency_us,
            evt.fast_path_actions.len()
        );
        for fp in &evt.fast_path_actions {
            println!(
                "        fp[{}] type={} target={} status={} verified={} -> {}",
                fp.action_id, fp.action_type, fp.target, fp.status, fp.verified, fp.detail
            );
        }
    }
    for res in &report.results {
        println!(
            "      action[{}] type={} target={} status={} verified={} -> {}",
            res.action_id, res.action_type, res.target, res.status, res.verified, res.detail
        );
    }
    if !plan.guardrail_notes.is_empty() {
        println!("      guardrails: {:?}", plan.guardrail_notes);
    }
}
