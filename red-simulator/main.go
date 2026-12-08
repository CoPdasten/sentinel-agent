package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"
)

func main() {
	targetLog := flag.String("target-log", "", "Target auth.log/syslog file to inject Red Team campaigns into")
	socketPath := flag.String("socket", "", "Direct Blue Team UDS socket path (alternative to --target-log)")
	dbPath := flag.String("db", "../data/sentinel_audit.db", "Blue Team SQLite audit DB path (opened strictly read-only)")
	delayMs := flag.Int("delay-ms", 150, "Delay in milliseconds between Red Team stages")
	waitSec := flag.Int("wait-sec", 2, "Seconds to wait for Blue Team pipeline before scoring")
	flag.Parse()

	if *targetLog == "" && *socketPath == "" {
		fmt.Fprintln(os.Stderr, "error: either --target-log or --socket must be specified")
		flag.Usage()
		os.Exit(2)
	}

	steps, summary := BuildCampaigns()
	sinceUTC := time.Now().UTC().Add(-1 * time.Second)
	delay := time.Duration(*delayMs) * time.Millisecond

	fmt.Println("=== Sentinel Red Team Simulator (Isolated) ===")
	if *targetLog != "" {
		if err := InjectIntoLog(*targetLog, steps, delay); err != nil {
			fmt.Fprintf(os.Stderr, "log injection failed: %v\n", err)
			os.Exit(1)
		}
	} else {
		if err := InjectOverUDS(*socketPath, steps, delay); err != nil {
			fmt.Fprintf(os.Stderr, "uds injection failed: %v\n", err)
			os.Exit(1)
		}
	}

	if *waitSec > 0 {
		time.Sleep(time.Duration(*waitSec) * time.Second)
	}

	db, err := OpenReadOnlySQLite(*dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scorecard db open failed: %v\n", err)
		os.Exit(1)
	}
	defer db.Close()

	sc, err := EvaluateScorecard(context.Background(), db, summary, sinceUTC)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scorecard query failed: %v\n", err)
		os.Exit(1)
	}
	PrintScorecard(sc)
}
