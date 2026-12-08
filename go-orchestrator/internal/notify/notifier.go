package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"sentinel-agent/go-orchestrator/internal/protocol"
)

// Notifier dispatches asynchronous alerts for critical threats, Fast-Path containments, and analyst approvals.
type Notifier interface {
	Notify(evt protocol.SensorEvent, plan protocol.ResponsePlan)
	NotifyApprovalPending(evt protocol.SensorEvent, plan protocol.ResponsePlan, approvalID int64)
	EnabledChannels() []string
	Close()
}

// Config configures Discord, Slack, and Telegram webhook sinks.
type Config struct {
	DiscordWebhook   string
	SlackWebhook     string
	TelegramBotToken string
	TelegramChatID   string
	TelegramAPIBase  string
	MinSeverity      string
	QueueSize        int
	HTTPClient       *http.Client
}

type alertPayload struct {
	Event      protocol.SensorEvent
	Plan       protocol.ResponsePlan
	ApprovalID int64
	OccurredAt time.Time
}

type sink interface {
	name() string
	send(ctx context.Context, client *http.Client, alert alertPayload) error
}

// Dispatcher enqueues alerts without blocking the UDS/IR hot path and fans out asynchronously.
type Dispatcher struct {
	cfg    Config
	client *http.Client
	logger *slog.Logger
	sinks  []sink

	mu     sync.RWMutex
	closed bool
	queue  chan alertPayload
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewDispatcher creates a background notification dispatcher for configured channels.
func NewDispatcher(cfg Config, logger *slog.Logger) *Dispatcher {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.MinSeverity == "" {
		cfg.MinSeverity = protocol.SeverityCritical
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = 128
	}
	if cfg.TelegramAPIBase == "" {
		cfg.TelegramAPIBase = "https://api.telegram.org"
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}

	sinks := make([]sink, 0, 3)
	if u := strings.TrimSpace(cfg.DiscordWebhook); u != "" {
		sinks = append(sinks, discordSink{webhookURL: u})
	}
	if u := strings.TrimSpace(cfg.SlackWebhook); u != "" {
		sinks = append(sinks, slackSink{webhookURL: u})
	}
	if tok, chat := strings.TrimSpace(cfg.TelegramBotToken), strings.TrimSpace(cfg.TelegramChatID); tok != "" && chat != "" {
		sinks = append(sinks, telegramSink{
			endpoint: fmt.Sprintf("%s/bot%s/sendMessage", strings.TrimRight(cfg.TelegramAPIBase, "/"), tok),
			chatID:   chat,
		})
	}

	ctx, cancel := context.WithCancel(context.Background())
	d := &Dispatcher{
		cfg:    cfg,
		client: client,
		logger: logger,
		sinks:  sinks,
		cancel: cancel,
	}

	if len(sinks) > 0 {
		d.queue = make(chan alertPayload, cfg.QueueSize)
		d.wg.Add(1)
		go d.worker(ctx)
	} else {
		d.closed = true
		cancel()
	}

	return d
}

// EnabledChannels returns the names of active notification channels without exposing secrets.
func (d *Dispatcher) EnabledChannels() []string {
	out := make([]string, len(d.sinks))
	for i, s := range d.sinks {
		out[i] = s.name()
	}
	return out
}

// Notify enqueues a critical or Fast-Path alert without blocking the caller.
func (d *Dispatcher) Notify(evt protocol.SensorEvent, plan protocol.ResponsePlan) {
	if len(d.sinks) == 0 || !shouldNotify(evt, plan, d.cfg.MinSeverity) {
		return
	}
	d.enqueue(alertPayload{
		Event:      evt,
		Plan:       plan,
		OccurredAt: time.Now().UTC(),
	})
}

// NotifyApprovalPending enqueues an analyst-approval request asynchronously regardless of MinSeverity.
func (d *Dispatcher) NotifyApprovalPending(evt protocol.SensorEvent, plan protocol.ResponsePlan, approvalID int64) {
	if len(d.sinks) == 0 {
		return
	}
	d.enqueue(alertPayload{
		Event:      evt,
		Plan:       plan,
		ApprovalID: approvalID,
		OccurredAt: time.Now().UTC(),
	})
}

func (d *Dispatcher) enqueue(payload alertPayload) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return
	}

	select {
	case d.queue <- payload:
	default:
		d.logger.Warn("notification queue full, dropping alert", "event_id", payload.Event.EventID)
	}
}

// Close closes the queue and waits up to 3s for in-flight notifications to drain.
func (d *Dispatcher) Close() {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.closed = true
	if d.queue != nil {
		close(d.queue)
	}
	d.mu.Unlock()

	done := make(chan struct{})
	go func() {
		d.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		d.logger.Warn("notification drain timed out, cancelling in-flight requests")
		d.cancel()
		<-done
	}
	d.cancel()
}

func (d *Dispatcher) worker(ctx context.Context) {
	defer d.wg.Done()
	for alert := range d.queue {
		d.dispatchOne(ctx, alert)
	}
}

func (d *Dispatcher) dispatchOne(ctx context.Context, alert alertPayload) {
	var wg sync.WaitGroup
	wg.Add(len(d.sinks))
	for _, s := range d.sinks {
		go func(target sink) {
			defer wg.Done()
			reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			if err := target.send(reqCtx, d.client, alert); err != nil {
				d.logger.Warn("webhook notification failed",
					"channel", target.name(),
					"event_id", alert.Event.EventID,
					"err", err,
				)
			}
		}(s)
	}
	wg.Wait()
}

func shouldNotify(evt protocol.SensorEvent, plan protocol.ResponsePlan, minSeverity string) bool {
	if evt.FastPathApplied {
		return true
	}
	if plan.Verdict == protocol.VerdictFalsePositive {
		return false
	}
	return severityRank(plan.Severity) >= severityRank(minSeverity)
}

func severityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case protocol.SeverityCritical:
		return 4
	case protocol.SeverityHigh:
		return 3
	case protocol.SeverityMedium:
		return 2
	case protocol.SeverityLow:
		return 1
	default:
		return 0
	}
}

func formatTargetEndpoint(evt protocol.SensorEvent) string {
	destIP := evt.DestIP
	if destIP == "" {
		destIP = "local"
	}
	if evt.DestPort > 0 {
		return fmt.Sprintf("%s:%d", destIP, evt.DestPort)
	}
	return destIP
}

func formatSummaryText(alert alertPayload) string {
	if s := strings.TrimSpace(alert.Plan.Reasoning); s != "" {
		return s
	}
	if s := strings.TrimSpace(alert.Event.RawSummary); s != "" {
		return s
	}
	return alert.Event.EventType
}

func formatFastPathText(evt protocol.SensorEvent) string {
	if !evt.FastPathApplied {
		return "No"
	}
	parts := make([]string, 0, len(evt.FastPathActions))
	for _, a := range evt.FastPathActions {
		parts = append(parts, fmt.Sprintf("%s(%s):%s", a.Type, a.Target, a.Status))
	}
	return fmt.Sprintf("Yes (%dus) [%s]", evt.FastPathLatencyUs, strings.Join(parts, ", "))
}

func formatActionsText(plan protocol.ResponsePlan) string {
	if len(plan.Actions) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(plan.Actions))
	for _, a := range plan.Actions {
		parts = append(parts, fmt.Sprintf("%s(%s)", a.Type, a.Target))
	}
	return strings.Join(parts, ", ")
}

type discordSink struct {
	webhookURL string
}

func (discordSink) name() string { return "discord" }

func (s discordSink) send(ctx context.Context, client *http.Client, alert alertPayload) error {
	evt := alert.Event
	plan := alert.Plan

	color := 0x3B82F6
	switch strings.ToLower(plan.Severity) {
	case protocol.SeverityCritical:
		color = 0xDC2626
	case protocol.SeverityHigh:
		color = 0xF59E0B
	}

	title := fmt.Sprintf("[SENTINEL] %s — %s", strings.ToUpper(plan.Severity), evt.EventType)
	if evt.FastPathApplied {
		title = "[FAST-PATH] " + title
	}
	if alert.ApprovalID > 0 {
		title = fmt.Sprintf("Analist Onayı Bekleniyor (ID: #%d) — %s", alert.ApprovalID, title)
	}

	mitre := plan.MitreTactic
	if mitre == "" {
		mitre = "Unclassified"
	}

	payload := map[string]any{
		"username": "sentinel-agent",
		"embeds": []map[string]any{
			{
				"title":       title,
				"description": formatSummaryText(alert),
				"color":       color,
				"timestamp":   alert.OccurredAt.Format(time.RFC3339),
				"fields": []map[string]any{
					{"name": "Event ID", "value": evt.EventID, "inline": true},
					{"name": "Source IP", "value": evt.SourceIP, "inline": true},
					{"name": "Target", "value": formatTargetEndpoint(evt), "inline": true},
					{"name": "Verdict & Confidence", "value": fmt.Sprintf("%s (%.2f)", plan.Verdict, plan.Confidence), "inline": true},
					{"name": "MITRE Tactic", "value": mitre, "inline": true},
					{"name": "Fast-Path", "value": formatFastPathText(evt), "inline": false},
					{"name": "Actions", "value": formatActionsText(plan), "inline": false},
				},
			},
		},
	}
	return postJSONWithRetry(ctx, client, s.webhookURL, payload)
}

type slackSink struct {
	webhookURL string
}

func (slackSink) name() string { return "slack" }

func (s slackSink) send(ctx context.Context, client *http.Client, alert alertPayload) error {
	evt := alert.Event
	plan := alert.Plan

	header := fmt.Sprintf("[SENTINEL] %s — %s", strings.ToUpper(plan.Severity), evt.EventType)
	if evt.FastPathApplied {
		header = "[FAST-PATH] " + header
	}
	if alert.ApprovalID > 0 {
		header = fmt.Sprintf("Analist Onayı Bekleniyor (ID: #%d) — %s", alert.ApprovalID, header)
	}
	mitre := plan.MitreTactic
	if mitre == "" {
		mitre = "Unclassified"
	}

	fallback := fmt.Sprintf("%s | src=%s target=%s mitre=%s verdict=%s (%.2f)",
		header, evt.SourceIP, formatTargetEndpoint(evt), mitre, plan.Verdict, plan.Confidence)

	payload := map[string]any{
		"text": fallback,
		"blocks": []map[string]any{
			{
				"type": "header",
				"text": map[string]any{
					"type": "plain_text",
					"text": header,
				},
			},
			{
				"type": "section",
				"fields": []map[string]any{
					{"type": "mrkdwn", "text": fmt.Sprintf("*Event ID:*\n`%s`", evt.EventID)},
					{"type": "mrkdwn", "text": fmt.Sprintf("*Source IP:*\n`%s`", evt.SourceIP)},
					{"type": "mrkdwn", "text": fmt.Sprintf("*Target:*\n`%s`", formatTargetEndpoint(evt))},
					{"type": "mrkdwn", "text": fmt.Sprintf("*Verdict:*\n%s (%.2f)", plan.Verdict, plan.Confidence)},
					{"type": "mrkdwn", "text": fmt.Sprintf("*MITRE Tactic:*\n%s", mitre)},
					{"type": "mrkdwn", "text": fmt.Sprintf("*Fast-Path:*\n%s", formatFastPathText(evt))},
				},
			},
			{
				"type": "section",
				"text": map[string]any{
					"type": "mrkdwn",
					"text": fmt.Sprintf("*Summary:* %s\n*Actions:* `%s`", formatSummaryText(alert), formatActionsText(plan)),
				},
			},
		},
	}
	return postJSONWithRetry(ctx, client, s.webhookURL, payload)
}

type telegramSink struct {
	endpoint string
	chatID   string
}

func (telegramSink) name() string { return "telegram" }

func (s telegramSink) send(ctx context.Context, client *http.Client, alert alertPayload) error {
	evt := alert.Event
	plan := alert.Plan

	tag := ""
	if evt.FastPathApplied {
		tag = "<b>[FAST-PATH]</b> "
	}
	if alert.ApprovalID > 0 {
		tag += fmt.Sprintf("<b>Analist Onayı Bekleniyor (ID: #%d)</b>\n", alert.ApprovalID)
	}
	mitre := plan.MitreTactic
	if mitre == "" {
		mitre = "Unclassified"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s<b>[SENTINEL] %s</b> — <code>%s</code>\n",
		tag, html.EscapeString(strings.ToUpper(plan.Severity)), html.EscapeString(evt.EventType))
	fmt.Fprintf(&b, "<b>Event ID:</b> <code>%s</code>\n", html.EscapeString(evt.EventID))
	fmt.Fprintf(&b, "<b>Source IP:</b> <code>%s</code>\n", html.EscapeString(evt.SourceIP))
	fmt.Fprintf(&b, "<b>Target:</b> <code>%s</code>\n", html.EscapeString(formatTargetEndpoint(evt)))
	fmt.Fprintf(&b, "<b>Verdict:</b> %s (%.2f)\n", html.EscapeString(plan.Verdict), plan.Confidence)
	fmt.Fprintf(&b, "<b>MITRE Tactic:</b> %s\n", html.EscapeString(mitre))
	fmt.Fprintf(&b, "<b>Fast-Path:</b> %s\n", html.EscapeString(formatFastPathText(evt)))
	fmt.Fprintf(&b, "<b>Actions:</b> <code>%s</code>\n", html.EscapeString(formatActionsText(plan)))
	if evt.Process != nil && evt.Process.Cmdline != "" {
		fmt.Fprintf(&b, "<b>Cmdline:</b> <code>%s</code>\n", html.EscapeString(evt.Process.Cmdline))
	}
	fmt.Fprintf(&b, "<b>Summary:</b> %s", html.EscapeString(formatSummaryText(alert)))

	payload := map[string]any{
		"chat_id":                  s.chatID,
		"text":                     b.String(),
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}
	return postJSONWithRetry(ctx, client, s.endpoint, payload)
}

func postJSONWithRetry(ctx context.Context, client *http.Client, url string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal webhook payload: %w", err)
	}

	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(250 * time.Millisecond):
			}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")

		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		lastErr = fmt.Errorf("http status %d", resp.StatusCode)
		if resp.StatusCode >= 400 && resp.StatusCode < 500 {
			// Do not retry client configuration/auth errors.
			return lastErr
		}
	}
	return lastErr
}
