package tools

import (
	"context"
	"strings"
	"sync"
	"time"

	"sentinel-agent/go-orchestrator/internal/protocol"
	"sentinel-agent/go-orchestrator/internal/storage"
)

// ThreatIntelResult captures reputation and allowlist signals for source/dest IPs.
type ThreatIntelResult struct {
	IPReputation string   `json:"ip_reputation"`
	Score        int      `json:"score"`
	Tags         []string `json:"tags"`
	IsAllowlist  bool     `json:"is_allowlist"`
	Role         string   `json:"role"`
}

// IncidentHistoryResult summarizes prior alerts seen for the source IP or host.
type IncidentHistoryResult struct {
	PriorCountForIP     int      `json:"prior_count_for_ip"`
	PriorMaliciousForIP int      `json:"prior_malicious_for_ip"`
	PriorCountForHost   int      `json:"prior_count_for_host"`
	IsRepeatOffender    bool     `json:"is_repeat_offender"`
	LastEventType       string   `json:"last_event_type,omitempty"`
	LastVerdict         string   `json:"last_verdict,omitempty"`
	FirstSeen           string   `json:"first_seen,omitempty"`
	LastSeen            string   `json:"last_seen,omitempty"`
	RecentMitreTactics  []string `json:"recent_mitre_tactics,omitempty"`
}

// ProcessTreeResult summarizes parent-child lineage and command-line risk flags.
type ProcessTreeResult struct {
	Lineage         string   `json:"lineage"`
	Flags           []string `json:"flags"`
	ParentProtected bool     `json:"parent_protected"`
	AdminAuthorized bool     `json:"admin_authorized"`
}

// EnrichedContext aggregates all parallel tool outputs sent to the LLM and guardrails.
type EnrichedContext struct {
	ThreatIntel     ThreatIntelResult     `json:"threat_intel"`
	IncidentHistory IncidentHistoryResult `json:"incident_history"`
	ProcessTree     ProcessTreeResult     `json:"process_tree"`
}

type intelEntry struct {
	reputation string
	score      int
	tags       []string
	allowlist  bool
	role       string
}

type historyEntry struct {
	eventID     string
	sourceIP    string
	host        string
	eventType   string
	verdict     string
	mitreTactic string
	recordedAt  time.Time
}

// ContextCollector gathers threat intel, incident history, and process tree concurrently.
type ContextCollector struct {
	mu      sync.RWMutex
	history []historyEntry
	intelDB map[string]intelEntry
	store   storage.HistoryStore
}

// NewContextCollector initializes local threat intel tables with in-memory incident history.
func NewContextCollector() *ContextCollector {
	return NewContextCollectorWithStore(nil)
}

// NewContextCollectorWithStore initializes local threat intel tables backed by a persistent HistoryStore.
func NewContextCollectorWithStore(store storage.HistoryStore) *ContextCollector {
	return &ContextCollector{
		store: store,
		intelDB: map[string]intelEntry{
			"185.220.101.42": {
				reputation: "malicious",
				score:      96,
				tags:       []string{"tor_exit", "ssh_bruteforce", "dropper_host"},
				role:       "external_threat_actor",
			},
			"45.142.212.61": {
				reputation: "malicious",
				score:      98,
				tags:       []string{"c2_relay", "reverse_shell_endpoint"},
				role:       "external_c2",
			},
			"10.0.0.1": {
				reputation: "trusted",
				score:      0,
				tags:       []string{"gateway"},
				allowlist:  true,
				role:       "core_gateway",
			},
			"10.0.0.2": {
				reputation: "trusted",
				score:      0,
				tags:       []string{"internal_dns"},
				allowlist:  true,
				role:       "core_dns",
			},
			"10.0.0.10": {
				reputation: "trusted",
				score:      0,
				tags:       []string{"corp_admin_bastion", "sre_jumpbox"},
				allowlist:  true,
				role:       "corp_admin_bastion",
			},
			"10.0.0.20": {
				reputation: "trusted",
				score:      0,
				tags:       []string{"corp_backup_server"},
				allowlist:  true,
				role:       "corp_backup_server",
			},
			"10.0.2.87": {
				reputation: "internal_untrusted",
				score:      45,
				tags:       []string{"internal_non_admin_workstation"},
				role:       "dev_workstation",
			},
		},
	}
}

// Collect executes all three context lookups in parallel via goroutines.
func (c *ContextCollector) Collect(ctx context.Context, evt protocol.SensorEvent) (EnrichedContext, time.Duration) {
	start := time.Now()
	collectCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	var (
		wg          sync.WaitGroup
		intelRes    ThreatIntelResult
		historyRes  IncidentHistoryResult
		procTreeRes ProcessTreeResult
	)

	wg.Add(3)

	go func() {
		defer wg.Done()
		select {
		case <-collectCtx.Done():
			return
		default:
			intelRes = c.lookupThreatIntel(evt.SourceIP)
		}
	}()

	go func() {
		defer wg.Done()
		select {
		case <-collectCtx.Done():
			return
		default:
			historyRes = c.lookupHistory(collectCtx, evt.SourceIP, evt.SensorHost)
		}
	}()

	go func() {
		defer wg.Done()
		select {
		case <-collectCtx.Done():
			return
		default:
			procTreeRes = analyzeProcessTree(evt, c.isAllowlistedIP(evt.SourceIP))
		}
	}()

	wg.Wait()

	return EnrichedContext{
		ThreatIntel:     intelRes,
		IncidentHistory: historyRes,
		ProcessTree:     procTreeRes,
	}, time.Since(start)
}

// RecordIncident stores a completed incident verdict and plan in persistent storage (or memory fallback).
func (c *ContextCollector) RecordIncident(ctx context.Context, evt protocol.SensorEvent, plan protocol.ResponsePlan) error {
	if c.store != nil {
		return c.store.SaveIncident(ctx, evt, plan)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.history = append(c.history, historyEntry{
		eventID:     evt.EventID,
		sourceIP:    evt.SourceIP,
		host:        evt.SensorHost,
		eventType:   evt.EventType,
		verdict:     plan.Verdict,
		mitreTactic: plan.MitreTactic,
		recordedAt:  time.Now().UTC(),
	})
	return nil
}

// RecordExecution updates the persisted audit record with the sensor's Frame 3 ExecutionReport.
func (c *ContextCollector) RecordExecution(ctx context.Context, report protocol.ExecutionReport) error {
	if c.store != nil {
		return c.store.UpdateExecutionReport(ctx, report)
	}
	return nil
}

// AddAllowlistIP registers a dynamically allowlisted IP in local threat intel.
func (c *ContextCollector) AddAllowlistIP(ip, label string) {
	if ip == "" {
		return
	}
	if label == "" {
		label = "dynamic_allowlist"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.intelDB[ip] = intelEntry{
		reputation: "trusted",
		score:      0,
		tags:       []string{label},
		allowlist:  true,
		role:       label,
	}
}

func (c *ContextCollector) isAllowlistedIP(ip string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	entry, ok := c.intelDB[ip]
	return ok && entry.allowlist
}

func (c *ContextCollector) lookupThreatIntel(ip string) ThreatIntelResult {
	c.mu.RLock()
	entry, ok := c.intelDB[ip]
	c.mu.RUnlock()
	if ok {
		tags := make([]string, len(entry.tags))
		copy(tags, entry.tags)
		return ThreatIntelResult{
			IPReputation: entry.reputation,
			Score:        entry.score,
			Tags:         tags,
			IsAllowlist:  entry.allowlist,
			Role:         entry.role,
		}
	}
	if strings.HasPrefix(ip, "10.") || strings.HasPrefix(ip, "192.168.") {
		return ThreatIntelResult{
			IPReputation: "internal_unknown",
			Score:        15,
			Tags:         []string{"rfc1918"},
			Role:         "internal_host",
		}
	}
	return ThreatIntelResult{
		IPReputation: "unknown_external",
		Score:        30,
		Tags:         []string{"external_ip"},
		Role:         "external_host",
	}
}

func (c *ContextCollector) lookupHistory(ctx context.Context, sourceIP, host string) IncidentHistoryResult {
	if c.store != nil {
		stats, err := c.store.LookupHistory(ctx, sourceIP, host)
		if err == nil {
			return IncidentHistoryResult{
				PriorCountForIP:     stats.PriorCountForIP,
				PriorMaliciousForIP: stats.PriorMaliciousForIP,
				PriorCountForHost:   stats.PriorCountForHost,
				IsRepeatOffender:    stats.IsRepeatOffender,
				LastEventType:       stats.LastEventType,
				LastVerdict:         stats.LastVerdict,
				FirstSeen:           stats.FirstSeen,
				LastSeen:            stats.LastSeen,
				RecentMitreTactics:  stats.RecentMitreTactics,
			}
		}
	}

	c.mu.RLock()
	defer c.mu.RUnlock()

	var res IncidentHistoryResult
	cutoff := time.Now().UTC().Add(-15 * time.Minute)
	seenTactics := make(map[string]struct{})
	for _, item := range c.history {
		if item.sourceIP == sourceIP && sourceIP != "" {
			res.PriorCountForIP++
			if item.verdict == protocol.VerdictMalicious {
				res.PriorMaliciousForIP++
				res.IsRepeatOffender = true
			}
			if item.mitreTactic != "" && item.verdict != protocol.VerdictFalsePositive && !item.recordedAt.Before(cutoff) {
				if _, dup := seenTactics[item.mitreTactic]; !dup {
					seenTactics[item.mitreTactic] = struct{}{}
					res.RecentMitreTactics = append(res.RecentMitreTactics, item.mitreTactic)
				}
			}
			res.LastEventType = item.eventType
			res.LastVerdict = item.verdict
		}
		if item.host == host && host != "" {
			res.PriorCountForHost++
		}
	}
	return res
}

var mitreKillChainOrder = []string{
	"Reconnaissance",
	"Resource Development",
	"Initial Access",
	"Execution",
	"Persistence",
	"Privilege Escalation",
	"Defense Evasion",
	"Credential Access",
	"Discovery",
	"Lateral Movement",
	"Collection",
	"Command and Control",
	"Exfiltration",
	"Impact",
}

func extractMitreStages(raw string) []int {
	lower := strings.ToLower(raw)
	var idxs []int
	for i, stage := range mitreKillChainOrder {
		if strings.Contains(lower, strings.ToLower(stage)) {
			idxs = append(idxs, i)
		}
	}
	return idxs
}

// IsAdjacentMitreTactic reports whether currentTactic sits one step below or above any prior tactic.
func IsAdjacentMitreTactic(priorTactics []string, currentTactic string) (string, string, bool) {
	curStages := extractMitreStages(currentTactic)
	if len(curStages) == 0 {
		return "", "", false
	}
	for _, prior := range priorTactics {
		for _, pIdx := range extractMitreStages(prior) {
			for _, cIdx := range curStages {
				diff := cIdx - pIdx
				if diff == 1 || diff == -1 {
					return mitreKillChainOrder[pIdx], mitreKillChainOrder[cIdx], true
				}
			}
		}
	}
	return "", "", false
}

func analyzeProcessTree(evt protocol.SensorEvent, srcAllowlisted bool) ProcessTreeResult {
	if evt.Process == nil {
		return ProcessTreeResult{
			Lineage: "network_only",
			Flags:   []string{},
		}
	}

	p := evt.Process
	parent := strings.ToLower(p.ParentName)
	proc := strings.ToLower(p.Name)
	cmd := strings.ToLower(p.Cmdline)

	lineage := p.ParentName + " -> " + p.Name
	flags := make([]string, 0, 4)

	parentProtected := parent == "sshd" || parent == "nginx" || parent == "httpd" ||
		parent == "apache2" || parent == "systemd" || parent == "launchd" || parent == "init"

	if (parent == "nginx" || parent == "apache2" || parent == "httpd" || parent == "php-fpm") &&
		(proc == "bash" || proc == "sh" || proc == "zsh" || proc == "dash" || proc == "python") {
		flags = append(flags, "web_to_shell")
	}

	if parent == "sshd" && (proc == "curl" || proc == "wget") &&
		(strings.Contains(cmd, "| sh") || strings.Contains(cmd, "| bash") || strings.Contains(cmd, "drop")) {
		flags = append(flags, "ssh_to_downloader")
	}

	if strings.Contains(cmd, "/dev/tcp/") || strings.Contains(cmd, "bash -i") || strings.Contains(cmd, "nc -e") {
		flags = append(flags, "reverse_shell_cmdline")
	}

	if proc == "nmap" || proc == "masscan" || evt.Metrics.UniquePorts >= 100 {
		flags = append(flags, "port_scanner")
	}

	if parentProtected {
		flags = append(flags, "protected_parent")
	}

	adminAuthorized := false
	if srcAllowlisted && evt.Metrics.FailedAttempts == 0 && len(flags) == 1 && flags[0] == "protected_parent" &&
		(proc == "rsync" || proc == "scp" || proc == "sftp") {
		flags = append(flags, "benign_admin_tool")
		adminAuthorized = true
	}

	return ProcessTreeResult{
		Lineage:         lineage,
		Flags:           flags,
		ParentProtected: parentProtected,
		AdminAuthorized: adminAuthorized,
	}
}
