package metrics

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"sentinel-agent/go-orchestrator/internal/protocol"
)

// Registry tracks lock-free orchestrator metrics and serves /metrics and /healthz.
type Registry struct {
	startedAt               time.Time
	healthCheck             func(context.Context) error
	eventsTotal             atomic.Uint64
	fastPathTotal           atomic.Uint64
	verdictMalicious        atomic.Uint64
	verdictSuspicious       atomic.Uint64
	verdictFalsePositive    atomic.Uint64
	guardrailOverridesTotal atomic.Uint64
	llmLatencyUsSum         atomic.Uint64
	llmLatencyCount         atomic.Uint64
}

// NewRegistry creates a thread-safe atomic metrics registry.
func NewRegistry(healthCheck func(context.Context) error) *Registry {
	return &Registry{
		startedAt:   time.Now().UTC(),
		healthCheck: healthCheck,
	}
}

// RecordEvent updates all atomic counters for a processed SensorEvent and ResponsePlan.
func (r *Registry) RecordEvent(evt protocol.SensorEvent, plan protocol.ResponsePlan) {
	r.eventsTotal.Add(1)
	if evt.FastPathApplied {
		r.fastPathTotal.Add(1)
	}
	switch plan.Verdict {
	case protocol.VerdictMalicious:
		r.verdictMalicious.Add(1)
	case protocol.VerdictSuspicious:
		r.verdictSuspicious.Add(1)
	case protocol.VerdictFalsePositive:
		r.verdictFalsePositive.Add(1)
	}
	if len(plan.GuardrailNotes) > 0 {
		r.guardrailOverridesTotal.Add(uint64(len(plan.GuardrailNotes)))
	}
	if plan.Latency.LLMMs >= 0 {
		us := uint64(math.Round(plan.Latency.LLMMs * 1000.0))
		r.llmLatencyUsSum.Add(us)
	}
	r.llmLatencyCount.Add(1)
}

// Handler returns an http.Handler serving /healthz and Prometheus v0.0.4 /metrics.
func (r *Registry) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", r.handleHealthz)
	mux.HandleFunc("/metrics", r.handleMetrics)
	return mux
}

func (r *Registry) handleHealthz(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	sqliteState := "disabled"
	status := "ok"
	code := http.StatusOK

	if r.healthCheck != nil {
		hcCtx, cancel := context.WithTimeout(req.Context(), 2*time.Second)
		err := r.healthCheck(hcCtx)
		cancel()
		if err != nil {
			sqliteState = "error: " + err.Error()
			status = "degraded"
			code = http.StatusServiceUnavailable
		} else {
			sqliteState = "ok"
		}
	}

	uptime := math.Round(time.Since(r.startedAt).Seconds()*1000) / 1000
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":         status,
		"uptime_seconds": uptime,
		"sqlite":         sqliteState,
	})
}

func (r *Registry) handleMetrics(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	llmSumMs := float64(r.llmLatencyUsSum.Load()) / 1000.0

	var b strings.Builder
	b.Grow(1024)
	fmt.Fprintln(&b, "# HELP sentinel_events_total Total sensor events processed by go-orchestrator.")
	fmt.Fprintln(&b, "# TYPE sentinel_events_total counter")
	fmt.Fprintf(&b, "sentinel_events_total %d\n", r.eventsTotal.Load())

	fmt.Fprintln(&b, "# HELP sentinel_fast_path_total Total events with rust-sensor Fast-Path containment applied.")
	fmt.Fprintln(&b, "# TYPE sentinel_fast_path_total counter")
	fmt.Fprintf(&b, "sentinel_fast_path_total %d\n", r.fastPathTotal.Load())

	fmt.Fprintln(&b, "# HELP sentinel_verdict_total Total incidents classified by verdict.")
	fmt.Fprintln(&b, "# TYPE sentinel_verdict_total counter")
	fmt.Fprintf(&b, "sentinel_verdict_total{verdict=\"malicious\"} %d\n", r.verdictMalicious.Load())
	fmt.Fprintf(&b, "sentinel_verdict_total{verdict=\"suspicious\"} %d\n", r.verdictSuspicious.Load())
	fmt.Fprintf(&b, "sentinel_verdict_total{verdict=\"false_positive\"} %d\n", r.verdictFalsePositive.Load())

	fmt.Fprintln(&b, "# HELP sentinel_guardrail_overrides_total Total guardrail notes/interventions applied.")
	fmt.Fprintln(&b, "# TYPE sentinel_guardrail_overrides_total counter")
	fmt.Fprintf(&b, "sentinel_guardrail_overrides_total %d\n", r.guardrailOverridesTotal.Load())

	fmt.Fprintln(&b, "# HELP sentinel_llm_latency_ms_sum Cumulative LLM inference latency in milliseconds.")
	fmt.Fprintln(&b, "# TYPE sentinel_llm_latency_ms_sum counter")
	fmt.Fprintf(&b, "sentinel_llm_latency_ms_sum %.3f\n", llmSumMs)

	fmt.Fprintln(&b, "# HELP sentinel_llm_latency_ms_count Total LLM analysis invocations.")
	fmt.Fprintln(&b, "# TYPE sentinel_llm_latency_ms_count counter")
	fmt.Fprintf(&b, "sentinel_llm_latency_ms_count %d\n", r.llmLatencyCount.Load())

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}

// StartServer binds addr synchronously, serves /metrics and /healthz, and shuts down cleanly on ctx.Done().
func StartServer(ctx context.Context, addr string, reg *Registry, logger *slog.Logger) (net.Addr, <-chan error, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("listen metrics %s: %w", addr, err)
	}

	srv := &http.Server{
		Handler:           reg.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = srv.Shutdown(shCtx)
		cancel()
	}()

	go func() {
		err := srv.Serve(ln)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		errCh <- err
		close(errCh)
	}()

	if logger != nil {
		logger.Info("metrics server listening", "addr", ln.Addr().String())
	}
	return ln.Addr(), errCh, nil
}
