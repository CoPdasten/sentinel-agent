package orchestrator

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"os"
	"sync"
	"time"

	"sentinel-agent/go-orchestrator/internal/guardrails"
	"sentinel-agent/go-orchestrator/internal/llm"
	"sentinel-agent/go-orchestrator/internal/metrics"
	"sentinel-agent/go-orchestrator/internal/notify"
	"sentinel-agent/go-orchestrator/internal/protocol"
	"sentinel-agent/go-orchestrator/internal/tools"
)

// ApprovalStore queues malicious events that require analyst approval before active containment.
type ApprovalStore interface {
	CreatePendingApproval(ctx context.Context, evt protocol.SensorEvent, plan protocol.ResponsePlan, proposed []protocol.ResponseAction) (int64, error)
}

// Server listens on a Unix Domain Socket and orchestrates enrichment, LLM analysis, and guardrails.
type Server struct {
	socketPath        string
	collector         *tools.ContextCollector
	analyzer          llm.Analyzer
	guardrails        *guardrails.Engine
	notifier          notify.Notifier
	metrics           *metrics.Registry
	approvalMode      bool
	approvalThreshold float64
	approvalStore     ApprovalStore
	logger            *slog.Logger

	mu       sync.Mutex
	listener net.Listener
}

// NewServer creates an orchestrator server bound to socketPath.
func NewServer(socketPath string, collector *tools.ContextCollector, analyzer llm.Analyzer, guard *guardrails.Engine, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}
	return &Server{
		socketPath: socketPath,
		collector:  collector,
		analyzer:   analyzer,
		guardrails: guard,
		logger:     logger,
	}
}

// SetNotifier attaches an asynchronous webhook notifier to the orchestrator server.
func (s *Server) SetNotifier(n notify.Notifier) {
	s.notifier = n
}

// SetMetrics attaches an atomic Prometheus metrics registry to the orchestrator server.
func (s *Server) SetMetrics(reg *metrics.Registry) {
	s.metrics = reg
}

// SetApprovalPolicy enables analyst approval gating for non-Fast-Path malicious actions below threshold.
func (s *Server) SetApprovalPolicy(enabled bool, threshold float64, store ApprovalStore) {
	if threshold <= 0 {
		threshold = 0.90
	}
	s.approvalMode = enabled
	s.approvalThreshold = threshold
	s.approvalStore = store
}

// ListenAndServe binds the UDS socket, serves connections, and shuts down cleanly on ctx.Done().
func (s *Server) ListenAndServe(ctx context.Context) error {
	if err := s.prepareSocket(); err != nil {
		return err
	}

	ln, err := net.Listen("unix", s.socketPath)
	if err != nil {
		return fmt.Errorf("listen unix %s: %w", s.socketPath, err)
	}
	if err := os.Chmod(s.socketPath, 0o600); err != nil {
		_ = ln.Close()
		return fmt.Errorf("chmod socket %s: %w", s.socketPath, err)
	}

	s.mu.Lock()
	s.listener = ln
	s.mu.Unlock()

	s.logger.Info("orchestrator listening", "socket", s.socketPath)

	var wg sync.WaitGroup
	go func() {
		<-ctx.Done()
		_ = ln.Close()
		_ = os.Remove(s.socketPath)
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			s.logger.Warn("accept error", "err", err)
			continue
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			s.handleConn(ctx, c)
		}(conn)
	}

	wg.Wait()
	return nil
}

func (s *Server) prepareSocket() error {
	info, err := os.Lstat(s.socketPath)
	if err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("path %s exists and is not a unix socket", s.socketPath)
		}
		if err := os.Remove(s.socketPath); err != nil {
			return fmt.Errorf("remove stale socket %s: %w", s.socketPath, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat socket %s: %w", s.socketPath, err)
	}
	return nil
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		var evt protocol.SensorEvent
		if err := json.Unmarshal(line, &evt); err != nil {
			s.logger.Warn("invalid sensor event JSON", "err", err)
			continue
		}

		plan := s.processEvent(ctx, evt)
		encoded, err := json.Marshal(plan)
		if err != nil {
			s.logger.Error("marshal response plan failed", "event_id", evt.EventID, "err", err)
			return
		}
		encoded = append(encoded, '\n')

		if err := conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
			s.logger.Warn("set write deadline failed", "err", err)
			return
		}
		if _, err := conn.Write(encoded); err != nil {
			s.logger.Warn("write response plan failed", "event_id", evt.EventID, "err", err)
			return
		}
		_ = conn.SetWriteDeadline(time.Time{})

		// Frame 3: ExecutionReport returned by rust-sensor (read with bounded deadline).
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if !scanner.Scan() {
			if err := scanner.Err(); err != nil && !errors.Is(err, io.EOF) && !os.IsTimeout(err) {
				s.logger.Warn("execution report read error", "event_id", evt.EventID, "err", err)
			}
			return
		}
		_ = conn.SetReadDeadline(time.Time{})

		var report protocol.ExecutionReport
		if err := json.Unmarshal(scanner.Bytes(), &report); err != nil {
			s.logger.Warn("invalid execution report JSON", "event_id", evt.EventID, "err", err)
			continue
		}
		if err := s.collector.RecordExecution(ctx, report); err != nil {
			s.logger.Warn("failed to persist execution report", "event_id", evt.EventID, "err", err)
		}

		s.logger.Info("incident cycle complete",
			"event_id", evt.EventID,
			"verdict", plan.Verdict,
			"confidence", plan.Confidence,
			"actions", len(plan.Actions),
			"exec_mode", report.Mode,
			"exec_us", report.TotalExecLatencyUs,
			"orch_ms", plan.Latency.TotalOrchestratorMs,
		)
	}

	if err := scanner.Err(); err != nil && !errors.Is(err, io.EOF) {
		s.logger.Debug("connection scanner ended", "err", err)
	}
}

func (s *Server) processEvent(ctx context.Context, evt protocol.SensorEvent) protocol.ResponsePlan {
	totalStart := time.Now()

	enriched, enrichDur := s.collector.Collect(ctx, evt)

	llmCtx, cancel := context.WithTimeout(ctx, 180*time.Second)
	dec, llmDur, err := s.analyzer.Analyze(llmCtx, evt, enriched)
	cancel()

	var fallbackNotes []string
	if err != nil {
		s.logger.Warn("llm analyzer failed, falling back to safe alert_only", "event_id", evt.EventID, "err", err)
		dec = llm.Decision{
			Verdict:     protocol.VerdictSuspicious,
			Confidence:  0.50,
			Severity:    protocol.SeverityMedium,
			MitreTactic: "Unclassified",
			Reasoning:   fmt.Sprintf("LLM unavailable (%v); safe fallback engaged.", err),
			Actions: []llm.ProposedAction{
				{
					Type:   protocol.ActionAlertOnly,
					Target: evt.SourceIP,
					Reason: "LLM fallback safe audit alert",
				},
			},
		}
		fallbackNotes = append(fallbackNotes, "llm_fallback: safe alert_only")
	}

	plan, guardDur := s.guardrails.Evaluate(evt, enriched, dec)
	if len(fallbackNotes) > 0 {
		plan.GuardrailNotes = append(fallbackNotes, plan.GuardrailNotes...)
	}

	var pendingApprovalID int64
	if s.approvalMode &&
		!evt.FastPathApplied &&
		plan.Verdict == protocol.VerdictMalicious &&
		plan.Confidence < s.approvalThreshold &&
		hasDestructiveAction(plan.Actions) &&
		s.approvalStore != nil {
		id, err := s.approvalStore.CreatePendingApproval(ctx, evt, plan, plan.Actions)
		if err != nil {
			s.logger.Warn("failed creating pending approval; continuing with alert_only", "event_id", evt.EventID, "err", err)
		} else {
			pendingApprovalID = id
		}
		plan.Actions = []protocol.ResponseAction{
			{
				ActionID: fmt.Sprintf("act-%s-1", evt.EventID),
				Type:     protocol.ActionAlertOnly,
				Target:   evt.SourceIP,
				Reason:   fmt.Sprintf("Pending analyst approval (ID: #%d)", pendingApprovalID),
				DryRun:   true,
			},
		}
		plan.GuardrailNotes = append(plan.GuardrailNotes,
			fmt.Sprintf("approval_required: queued pending_approval id=#%d (confidence %.2f < %.2f)",
				pendingApprovalID, plan.Confidence, s.approvalThreshold))
	}

	totalDur := time.Since(totalStart)
	plan.Latency = protocol.LatencyMetrics{
		EnrichMs:            roundMs(enrichDur),
		LLMMs:               roundMs(llmDur),
		GuardrailMs:         roundMs(guardDur),
		TotalOrchestratorMs: roundMs(totalDur),
	}

	if err := s.collector.RecordIncident(ctx, evt, plan); err != nil {
		s.logger.Warn("failed to persist incident", "event_id", evt.EventID, "err", err)
	}
	if s.metrics != nil {
		s.metrics.RecordEvent(evt, plan)
	}
	if s.notifier != nil {
		if pendingApprovalID > 0 {
			s.notifier.NotifyApprovalPending(evt, plan, pendingApprovalID)
		} else {
			s.notifier.Notify(evt, plan)
		}
	}
	return plan
}

func hasDestructiveAction(actions []protocol.ResponseAction) bool {
	for _, a := range actions {
		if a.Type == protocol.ActionBlockIP || a.Type == protocol.ActionKillProcess || a.Type == protocol.ActionIsolateHost {
			return true
		}
	}
	return false
}

func roundMs(d time.Duration) float64 {
	ms := float64(d.Microseconds()) / 1000.0
	return math.Round(ms*1000) / 1000
}
