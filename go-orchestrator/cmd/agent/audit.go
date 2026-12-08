package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"text/tabwriter"

	"sentinel-agent/go-orchestrator/internal/storage"
)

func runAuditCLI(args []string) int {
	if len(args) == 0 {
		printAuditUsage()
		return 1
	}

	sub := args[0]
	rest := args[1:]
	ctx := context.Background()

	switch sub {
	case "summary":
		fs := flag.NewFlagSet("audit summary", flag.ContinueOnError)
		dbPath := fs.String("db", "./data/sentinel_audit.db", "SQLite audit database path")
		limit := fs.Int("limit", 10, "Number of recent incidents to display")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(rest); err != nil {
			return 2
		}

		store, err := storage.OpenSQLite(*dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening db: %v\n", err)
			return 1
		}
		defer store.Close()

		sum, err := store.GetSummary(ctx, *limit)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error reading summary: %v\n", err)
			return 1
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(sum)
			return 0
		}

		fmt.Printf("Sentinel Audit Summary (%s)\n", *dbPath)
		fmt.Printf("  Total Incidents : %d (malicious=%d, suspicious=%d, false_positive=%d, fast_path=%d)\n",
			sum.TotalIncidents, sum.MaliciousCount, sum.SuspiciousCount, sum.FalsePositiveCount, sum.FastPathCount)
		fmt.Printf("  Allowlist IPs   : %d\n", sum.AllowlistCount)

		if len(sum.RepeatOffenders) > 0 {
			fmt.Println("\nRepeat Offenders:")
			tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "SOURCE_IP\tTOTAL\tMALICIOUS\tLAST_EVENT\tLAST_VERDICT")
			for _, r := range sum.RepeatOffenders {
				fmt.Fprintf(tw, "%s\t%d\t%d\t%s\t%s\n", r.SourceIP, r.TotalEvents, r.MaliciousCount, r.LastEventType, r.LastVerdict)
			}
			_ = tw.Flush()
		}

		if len(sum.RecentIncidents) > 0 {
			fmt.Println("\nRecent Incidents:")
			tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tEVENT_ID\tSOURCE_IP\tTYPE\tVERDICT\tCONF\tFAST_PATH\tEXEC_MODE")
			for _, inc := range sum.RecentIncidents {
				fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%.2f\t%v\t%s\n",
					inc.ID, inc.EventID, inc.SourceIP, inc.EventType, inc.Verdict, inc.Confidence, inc.FastPathApplied, inc.ExecMode)
			}
			_ = tw.Flush()
		}
		return 0

	case "repeat-offenders":
		fs := flag.NewFlagSet("audit repeat-offenders", flag.ContinueOnError)
		dbPath := fs.String("db", "./data/sentinel_audit.db", "SQLite audit database path")
		minMal := fs.Int("min-malicious", 1, "Minimum malicious events")
		if err := fs.Parse(rest); err != nil {
			return 2
		}

		store, err := storage.OpenSQLite(*dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening db: %v\n", err)
			return 1
		}
		defer store.Close()

		rows, err := store.ListRepeatOffenders(ctx, *minMal)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error querying repeat offenders: %v\n", err)
			return 1
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "SOURCE_IP\tTOTAL\tMALICIOUS\tSUSPICIOUS\tFP\tLAST_SEEN\tLAST_VERDICT")
		for _, r := range rows {
			fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%s\t%s\n",
				r.SourceIP, r.TotalEvents, r.MaliciousCount, r.SuspiciousCount, r.FalsePositiveCount, r.LastSeen, r.LastVerdict)
		}
		_ = tw.Flush()
		return 0

	case "prune":
		fs := flag.NewFlagSet("audit prune", flag.ContinueOnError)
		dbPath := fs.String("db", "./data/sentinel_audit.db", "SQLite audit database path")
		days := fs.Int("days", 30, "Delete records older than N days")
		if err := fs.Parse(rest); err != nil {
			return 2
		}

		store, err := storage.OpenSQLite(*dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening db: %v\n", err)
			return 1
		}
		defer store.Close()

		deleted, err := store.PruneOlderThan(ctx, *days)
		if err != nil {
			fmt.Fprintf(os.Stderr, "prune failed: %v\n", err)
			return 1
		}
		fmt.Printf("Pruned %d incident(s) older than %d day(s) from %s\n", deleted, *days, *dbPath)
		return 0

	case "allowlist":
		return runAllowlistCLI(ctx, rest)

	case "pending":
		return runPendingCLI(ctx, rest)

	case "approve":
		return runResolveApprovalCLI(ctx, rest, "approved")

	case "reject":
		return runResolveApprovalCLI(ctx, rest, "rejected")

	default:
		printAuditUsage()
		return 1
	}
}

func runAllowlistCLI(ctx context.Context, args []string) int {
	if len(args) == 0 {
		printAuditUsage()
		return 1
	}
	action := args[0]
	rest := args[1:]

	switch action {
	case "list":
		fs := flag.NewFlagSet("audit allowlist list", flag.ContinueOnError)
		dbPath := fs.String("db", "./data/sentinel_audit.db", "SQLite audit database path")
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		store, err := storage.OpenSQLite(*dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening db: %v\n", err)
			return 1
		}
		defer store.Close()

		entries, err := store.ListAllowlist(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "list allowlist failed: %v\n", err)
			return 1
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "IP\tLABEL\tADDED_AT")
		for _, e := range entries {
			fmt.Fprintf(tw, "%s\t%s\t%s\n", e.IP, e.Label, e.AddedAt)
		}
		_ = tw.Flush()
		return 0

	case "add":
		fs := flag.NewFlagSet("audit allowlist add", flag.ContinueOnError)
		dbPath := fs.String("db", "./data/sentinel_audit.db", "SQLite audit database path")
		ip := fs.String("ip", "", "IP address to allowlist")
		label := fs.String("label", "trusted_host", "Optional label")
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		if *ip == "" {
			fmt.Fprintln(os.Stderr, "error: --ip is required")
			return 2
		}
		store, err := storage.OpenSQLite(*dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening db: %v\n", err)
			return 1
		}
		defer store.Close()

		if err := store.AddAllowlistIP(ctx, *ip, *label); err != nil {
			fmt.Fprintf(os.Stderr, "add allowlist failed: %v\n", err)
			return 1
		}
		fmt.Printf("Added %s (%s) to allowlist in %s\n", *ip, *label, *dbPath)
		return 0

	case "remove":
		fs := flag.NewFlagSet("audit allowlist remove", flag.ContinueOnError)
		dbPath := fs.String("db", "./data/sentinel_audit.db", "SQLite audit database path")
		ip := fs.String("ip", "", "IP address to remove")
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		if *ip == "" {
			fmt.Fprintln(os.Stderr, "error: --ip is required")
			return 2
		}
		store, err := storage.OpenSQLite(*dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening db: %v\n", err)
			return 1
		}
		defer store.Close()

		removed, err := store.RemoveAllowlistIP(ctx, *ip)
		if err != nil {
			fmt.Fprintf(os.Stderr, "remove allowlist failed: %v\n", err)
			return 1
		}
		if removed {
			fmt.Printf("Removed %s from allowlist in %s\n", *ip, *dbPath)
		} else {
			fmt.Printf("IP %s was not in allowlist\n", *ip)
		}
		return 0

	default:
		printAuditUsage()
		return 1
	}
}

func runPendingCLI(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("audit pending", flag.ContinueOnError)
	dbPath := fs.String("db", "./data/sentinel_audit.db", "SQLite audit database path")
	statusFilter := fs.String("status", "pending", "Filter by status (pending|approved|rejected|all)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	store, err := storage.OpenSQLite(*dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error opening db: %v\n", err)
		return 1
	}
	defer store.Close()

	filter := *statusFilter
	if filter == "all" {
		filter = ""
	}
	items, err := store.ListPendingApprovals(ctx, filter)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error querying pending approvals: %v\n", err)
		return 1
	}

	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSTATUS\tEVENT_ID\tSRC_IP\tCONF\tMITRE_TACTIC\tACTIONS\tCREATED_AT")
	for _, it := range items {
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%.2f\t%s\t%s\t%s\n",
			it.ID, it.Status, it.EventID, it.SrcIP, it.Confidence, it.MitreTactic, it.ProposedActionsJSON, it.CreatedAt)
	}
	_ = tw.Flush()
	return 0
}

func runResolveApprovalCLI(ctx context.Context, args []string, targetStatus string) int {
	fs := flag.NewFlagSet("audit "+targetStatus, flag.ContinueOnError)
	dbPath := fs.String("db", "./data/sentinel_audit.db", "SQLite audit database path")
	id := fs.Int64("id", 0, "Pending approval ID")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *id <= 0 {
		fmt.Fprintln(os.Stderr, "error: --id (> 0) is required")
		return 2
	}

	store, err := storage.OpenSQLite(*dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error opening db: %v\n", err)
		return 1
	}
	defer store.Close()

	resolved, err := store.ResolvePendingApproval(ctx, *id, targetStatus)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to %s approval #%d: %v\n", targetStatus, *id, err)
		return 1
	}
	fmt.Printf("Approval #%d %s (event=%s src_ip=%s tactic=%s)\n",
		resolved.ID, resolved.Status, resolved.EventID, resolved.SrcIP, resolved.MitreTactic)
	return 0
}

func printAuditUsage() {
	fmt.Fprintln(os.Stderr, `Usage: sentinel-agent audit <subcommand> [flags]
Subcommands:
  summary           [--db PATH] [--limit 10] [--json]
  repeat-offenders  [--db PATH] [--min-malicious 1]
  prune             [--db PATH] [--days 30]
  allowlist list    [--db PATH]
  allowlist add     --ip IP [--label TEXT] [--db PATH]
  allowlist remove  --ip IP [--db PATH]
  pending           [--db PATH] [--status pending|approved|rejected|all]
  approve           --id N [--db PATH]
  reject            --id N [--db PATH]`)
}
