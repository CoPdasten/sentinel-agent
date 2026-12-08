package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"sentinel-agent/go-orchestrator/internal/guardrails"
	"sentinel-agent/go-orchestrator/internal/llm"
	"sentinel-agent/go-orchestrator/internal/metrics"
	"sentinel-agent/go-orchestrator/internal/notify"
	"sentinel-agent/go-orchestrator/internal/orchestrator"
	"sentinel-agent/go-orchestrator/internal/storage"
	"sentinel-agent/go-orchestrator/internal/tools"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "audit" {
		os.Exit(runAuditCLI(os.Args[2:]))
	}

	socketPath := flag.String("socket", "/tmp/sentinel.sock", "Unix Domain Socket path")
	llmProvider := flag.String("llm-provider", "ollama", "LLM provider: ollama | openrouter | vllm | openai")
	llmURL := flag.String("llm-url", "", "Override LLM API base URL (optional)")
	ollamaURL := flag.String("ollama-url", "http://localhost:11434", "Local Ollama API base URL")
	apiKey := flag.String("api-key", "", "API key for OpenRouter/OpenAI/vLLM (falls back to OPENROUTER_API_KEY / OPENAI_API_KEY)")
	model := flag.String("model", llm.DefaultModel, "LLM model name")
	dryRun := flag.Bool("dry-run", true, "Emit actions with dry_run=true for safe simulation")
	minConfidence := flag.Float64("min-confidence", 0.70, "Minimum confidence for destructive actions")
	mockLLM := flag.Bool("mock-llm", false, "Use deterministic mock analyzer instead of LLM (for offline UDS tests)")
	dbPath := flag.String("db", "./data/sentinel_audit.db", "SQLite audit and repeat-offender database path")
	retentionDays := flag.Int("retention-days", 30, "Prune audit records older than N days on startup (0 disables)")
	discordWebhook := flag.String("discord-webhook", "", "Discord webhook URL (or SENTINEL_DISCORD_WEBHOOK)")
	slackWebhook := flag.String("slack-webhook", "", "Slack webhook URL (or SENTINEL_SLACK_WEBHOOK)")
	tgToken := flag.String("telegram-bot-token", "", "Telegram Bot API token (or SENTINEL_TELEGRAM_BOT_TOKEN)")
	tgChatID := flag.String("telegram-chat-id", "", "Telegram target chat ID (or SENTINEL_TELEGRAM_CHAT_ID)")
	notifyMinSev := flag.String("notify-min-severity", "critical", "Minimum severity to trigger async notifications: critical|high|medium")
	metricsAddr := flag.String("metrics-addr", "127.0.0.1:9109", "HTTP listen address for /metrics and /healthz (empty disables)")
	approvalMode := flag.Bool("approval-mode", false, "Require analyst approval for non-Fast-Path malicious actions below --approval-threshold")
	approvalThreshold := flag.Float64("approval-threshold", 0.90, "Confidence threshold below which malicious actions wait for analyst approval")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	store, err := storage.OpenSQLite(*dbPath)
	if err != nil {
		logger.Error("failed to open sqlite audit store", "db", *dbPath, "err", err)
		os.Exit(1)
	}
	defer func() {
		if err := store.Close(); err != nil {
			logger.Warn("failed closing sqlite audit store", "err", err)
		}
	}()
	logger.Info("audit store ready", "db", *dbPath)

	if *retentionDays > 0 {
		pruned, err := store.PruneOlderThan(ctx, *retentionDays)
		if err != nil {
			logger.Warn("startup audit retention prune failed", "err", err)
		} else if pruned > 0 {
			logger.Info("startup audit retention pruned old records", "deleted", pruned, "days", *retentionDays)
		}
	}

	guardCfg := guardrails.DefaultConfig(*dryRun, *minConfidence)
	collector := tools.NewContextCollectorWithStore(store)

	if entries, err := store.ListAllowlist(ctx); err != nil {
		logger.Warn("failed to load allowlist from sqlite", "err", err)
	} else if len(entries) > 0 {
		for _, e := range entries {
			guardCfg.AddProtectedIP(e.IP)
			collector.AddAllowlistIP(e.IP, e.Label)
		}
		logger.Info("loaded dynamic allowlist entries", "count", len(entries))
	}

	guard := guardrails.NewEngine(guardCfg)

	var analyzer llm.Analyzer
	if *mockLLM {
		logger.Info("starting with deterministic mock analyzer (--mock-llm=true)")
		analyzer = llm.RuleBasedMockAnalyzer{}
	} else {
		provider := strings.ToLower(strings.TrimSpace(*llmProvider))
		switch provider {
		case "", "ollama":
			baseURL := *ollamaURL
			if *llmURL != "" {
				baseURL = *llmURL
			}
			client := llm.NewOllamaClient(baseURL, *model)
			probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			ok, err := client.CheckHealth(probeCtx)
			cancel()
			if err != nil {
				logger.Warn("ollama probe failed; events will trigger safe fallback until Ollama is reachable",
					"url", baseURL, "model", *model, "err", err)
			} else if !ok {
				logger.Warn("ollama reachable but target model not found in /api/tags", "model", *model)
			} else {
				logger.Info("ollama ready", "url", baseURL, "model", *model)
			}
			analyzer = client

		case "openrouter", "vllm", "openai":
			key := strings.TrimSpace(*apiKey)
			if key == "" {
				if provider == "openrouter" {
					key = os.Getenv("OPENROUTER_API_KEY")
				} else {
					key = os.Getenv("OPENAI_API_KEY")
				}
			}
			selectedModel := *model
			if provider == "openrouter" && selectedModel == llm.DefaultModel {
				selectedModel = "qwen/qwen-2.5-coder-7b-instruct"
			}
			client := llm.NewOpenAICompatClient(provider, *llmURL, selectedModel, key)
			logger.Info("llm provider configured", "provider", provider, "url", client.BaseURL, "model", client.Model)
			analyzer = client

		default:
			logger.Error("unsupported --llm-provider", "provider", *llmProvider)
			os.Exit(2)
		}
	}

	srv := orchestrator.NewServer(*socketPath, collector, analyzer, guard, logger)
	if *approvalMode {
		srv.SetApprovalPolicy(true, *approvalThreshold, store)
		logger.Info("analyst approval gate enabled", "threshold", *approvalThreshold)
	}

	notifier := notify.NewDispatcher(notify.Config{
		DiscordWebhook:   envFallback(*discordWebhook, "SENTINEL_DISCORD_WEBHOOK"),
		SlackWebhook:     envFallback(*slackWebhook, "SENTINEL_SLACK_WEBHOOK"),
		TelegramBotToken: envFallback(*tgToken, "SENTINEL_TELEGRAM_BOT_TOKEN"),
		TelegramChatID:   envFallback(*tgChatID, "SENTINEL_TELEGRAM_CHAT_ID"),
		MinSeverity:      *notifyMinSev,
	}, logger)
	defer notifier.Close()
	if channels := notifier.EnabledChannels(); len(channels) > 0 {
		srv.SetNotifier(notifier)
		logger.Info("async notifier ready", "channels", channels, "min_severity", *notifyMinSev)
	}

	var metricsDone <-chan error
	if addr := strings.TrimSpace(*metricsAddr); addr != "" {
		reg := metrics.NewRegistry(store.Ping)
		srv.SetMetrics(reg)
		_, errCh, err := metrics.StartServer(ctx, addr, reg, logger)
		if err != nil {
			logger.Error("failed to start metrics server", "addr", addr, "err", err)
			os.Exit(1)
		}
		metricsDone = errCh
	}

	if err := srv.ListenAndServe(ctx); err != nil {
		logger.Error("orchestrator exited with error", "err", err)
		os.Exit(1)
	}
	if metricsDone != nil {
		if err := <-metricsDone; err != nil {
			logger.Warn("metrics server exited with error", "err", err)
		}
	}
	logger.Info("orchestrator shut down cleanly")
}

func envFallback(flagVal, envKey string) string {
	if v := strings.TrimSpace(flagVal); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv(envKey))
}
