use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::executor::{unblock_ip_with_runner, CommandRunner, EnforcementBackend};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BanEntry {
    pub ip: String,
    pub expires_at_ms: u64,
    pub backend: String,
    pub live_enforce: bool,
}

/// Persists active IP bans to disk and runs an async TTL unban loop.
pub struct BanManager {
    state_path: PathBuf,
    ttl: Duration,
    backend: EnforcementBackend,
    live_enforce: bool,
    runner: Arc<dyn CommandRunner>,
    bans: Mutex<HashMap<String, BanEntry>>,
}

impl BanManager {
    pub fn load_or_new(
        state_path: PathBuf,
        ttl: Duration,
        backend: EnforcementBackend,
        live_enforce: bool,
        runner: Arc<dyn CommandRunner>,
    ) -> Self {
        let mut initial = HashMap::new();
        if let Ok(raw) = fs::read_to_string(&state_path) {
            if let Ok(entries) = serde_json::from_str::<Vec<BanEntry>>(&raw) {
                for e in entries {
                    initial.insert(e.ip.clone(), e);
                }
            }
        }

        let effective_live = live_enforce && backend != EnforcementBackend::Simulation;
        Self {
            state_path,
            ttl,
            backend: if effective_live {
                backend
            } else {
                EnforcementBackend::Simulation
            },
            live_enforce: effective_live,
            runner,
            bans: Mutex::new(initial),
        }
    }

    pub fn record_ban(&self, ip: &str) {
        let now = now_unix_ms();
        let ttl_ms = self.ttl.as_millis() as u64;
        let entry = BanEntry {
            ip: ip.to_owned(),
            expires_at_ms: now.saturating_add(ttl_ms),
            backend: self.backend.as_str().to_owned(),
            live_enforce: self.live_enforce,
        };

        let mut guard = self.bans.lock().expect("ban lock poisoned");
        guard.insert(ip.to_owned(), entry);
        if let Err(e) = persist_entries(&self.state_path, &guard) {
            eprintln!("[WARN] failed persisting ban state {}: {}", self.state_path.display(), e);
        }
    }

    /// Removes and unblocks all expired bans, persisting the updated state atomically.
    pub fn sweep_expired(&self) -> Vec<(String, String)> {
        let now = now_unix_ms();
        let expired: Vec<BanEntry> = {
            let mut guard = self.bans.lock().expect("ban lock poisoned");
            let expired_keys: Vec<String> = guard
                .iter()
                .filter(|(_, e)| e.expires_at_ms <= now)
                .map(|(k, _)| k.clone())
                .collect();

            if expired_keys.is_empty() {
                return Vec::new();
            }

            let mut removed = Vec::with_capacity(expired_keys.len());
            for key in expired_keys {
                if let Some(entry) = guard.remove(&key) {
                    removed.push(entry);
                }
            }
            if let Err(e) = persist_entries(&self.state_path, &guard) {
                eprintln!("[WARN] failed persisting unban state {}: {}", self.state_path.display(), e);
            }
            removed
        };

        let mut results = Vec::with_capacity(expired.len());
        for entry in expired {
            let entry_backend = EnforcementBackend::from_str_arg(&entry.backend)
                .unwrap_or(self.backend);
            let entry_live = entry.live_enforce && self.live_enforce;
            match unblock_ip_with_runner(
                self.runner.as_ref(),
                entry_backend,
                entry_live,
                &entry.ip,
            ) {
                Ok(detail) => {
                    println!("  * [UNBAN] ip={} -> {}", entry.ip, detail);
                    results.push((entry.ip, detail));
                }
                Err(err) => {
                    eprintln!("  * [UNBAN ERROR] ip={} -> {}", entry.ip, err);
                    results.push((entry.ip, format!("error: {}", err)));
                }
            }
        }
        results
    }

    #[allow(dead_code)]
    pub fn active_count(&self) -> usize {
        self.bans.lock().expect("ban lock poisoned").len()
    }

    pub fn spawn_unban_loop(
        self: Arc<Self>,
        tick: Duration,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(tick);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        self.sweep_expired();
                    }
                }
            }
        })
    }
}

fn persist_entries(path: &Path, map: &HashMap<String, BanEntry>) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    let mut entries: Vec<&BanEntry> = map.values().collect();
    entries.sort_by(|a, b| a.ip.cmp(&b.ip));
    let json = serde_json::to_vec_pretty(&entries).map_err(|e| e.to_string())?;

    let tmp_path = path.with_extension("json.tmp");
    fs::write(&tmp_path, json).map_err(|e| e.to_string())?;
    fs::rename(&tmp_path, path).map_err(|e| e.to_string())?;
    Ok(())
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executor::{system_runner, CmdOutput};
    use tokio::time::sleep;

    struct MockUnbanRunner {
        calls: Mutex<Vec<(String, Vec<String>)>>,
    }

    impl MockUnbanRunner {
        fn new() -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
            }
        }

        fn recorded(&self) -> Vec<(String, Vec<String>)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl CommandRunner for MockUnbanRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<CmdOutput, String> {
            self.calls.lock().unwrap().push((
                program.to_owned(),
                args.iter().map(|s| (*s).to_owned()).collect(),
            ));
            Ok(CmdOutput {
                success: true,
                stdout: String::new(),
                stderr: String::new(),
            })
        }
    }

    #[tokio::test]
    async fn ttl_unban_expires_and_invokes_nftables_delete_after_50ms() {
        let state_path = std::env::temp_dir()
            .join(format!("sentinel-ban-nft-{}.json", std::process::id()));
        let _ = fs::remove_file(&state_path);

        let runner = Arc::new(MockUnbanRunner::new());
        let mgr = Arc::new(BanManager::load_or_new(
            state_path.clone(),
            Duration::from_millis(50),
            EnforcementBackend::LinuxNftables,
            true,
            runner.clone(),
        ));

        mgr.record_ban("185.220.101.42");
        assert_eq!(mgr.active_count(), 1);
        assert!(state_path.exists());

        // Reload from persisted JSON to verify restart resilience.
        let reloaded = Arc::new(BanManager::load_or_new(
            state_path.clone(),
            Duration::from_millis(50),
            EnforcementBackend::LinuxNftables,
            true,
            runner.clone(),
        ));
        assert_eq!(reloaded.active_count(), 1);

        let (tx, rx) = watch::channel(false);
        let handle = reloaded.clone().spawn_unban_loop(Duration::from_millis(15), rx);

        sleep(Duration::from_millis(120)).await;
        let _ = tx.send(true);
        handle.await.expect("unban loop joined cleanly");

        assert_eq!(reloaded.active_count(), 0);
        let calls = runner.recorded();
        assert!(
            calls.iter().any(|(prog, args)| {
                prog == "nft"
                    && args == &["delete", "element", "inet", "sentinel", "blocklist_v4", "{ 185.220.101.42 }"]
            }),
            "expected nft delete element call, got {:?}",
            calls
        );

        let _ = fs::remove_file(&state_path);
    }

    #[tokio::test]
    async fn ttl_unban_simulation_mode_never_invokes_os_command() {
        let state_path = std::env::temp_dir()
            .join(format!("sentinel-ban-sim-{}.json", std::process::id()));
        let _ = fs::remove_file(&state_path);

        let runner = Arc::new(MockUnbanRunner::new());
        let mgr = Arc::new(BanManager::load_or_new(
            state_path.clone(),
            Duration::from_millis(30),
            EnforcementBackend::MacOsPfctl,
            false,
            runner.clone(),
        ));

        mgr.record_ban("45.142.212.61");
        let (tx, rx) = watch::channel(false);
        let handle = mgr.clone().spawn_unban_loop(Duration::from_millis(10), rx);

        sleep(Duration::from_millis(80)).await;
        let _ = tx.send(true);
        handle.await.expect("unban loop joined cleanly");

        assert_eq!(mgr.active_count(), 0);
        assert!(
            runner.recorded().is_empty(),
            "simulation mode must never execute OS commands: {:?}",
            runner.recorded()
        );

        let _ = fs::remove_file(&state_path);
    }

    #[test]
    fn unblock_helper_supports_iptables_and_pfctl() {
        let runner = MockUnbanRunner::new();
        let ipt = unblock_ip_with_runner(
            &runner,
            EnforcementBackend::LinuxIptables,
            true,
            "10.0.2.87",
        )
        .expect("iptables unblock");
        assert!(ipt.contains("iptables"));

        let pf = unblock_ip_with_runner(
            &runner,
            EnforcementBackend::MacOsPfctl,
            true,
            "185.220.101.42",
        )
        .expect("pfctl unblock");
        assert!(pf.contains("pfctl"));

        let calls = runner.recorded();
        assert_eq!(calls[0], ("iptables".to_owned(), vec!["-D".into(), "INPUT".into(), "-s".into(), "10.0.2.87".into(), "-j".into(), "DROP".into()]));
        assert_eq!(calls[1], ("pfctl".to_owned(), vec!["-t".into(), "sentinel_block".into(), "-T".into(), "delete".into(), "185.220.101.42".into()]));

        // Sanity check system_runner constructor compiles cleanly.
        let _ = system_runner();
    }
}
