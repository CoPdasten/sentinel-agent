package metrics

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"sentinel-agent/go-orchestrator/internal/protocol"
)

func TestMetricsAndHealthzEndpointsConcurrent(t *testing.T) {
	var dbBroken atomic.Bool
	reg := NewRegistry(func(ctx context.Context) error {
		if dbBroken.Load() {
			return errors.New("db locked")
		}
		return nil
	})

	const workers = 8
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(idx int) {
			defer wg.Done()
			evt := protocol.SensorEvent{
				EventID:         "evt-m",
				FastPathApplied: idx%2 == 0,
			}
			verdict := protocol.VerdictMalicious
			var notes []string
			if idx%2 == 1 {
				verdict = protocol.VerdictFalsePositive
				notes = []string{"guardrail_override"}
			}
			plan := protocol.ResponsePlan{
				Verdict:        verdict,
				GuardrailNotes: notes,
				Latency:        protocol.LatencyMetrics{LLMMs: 12.5},
			}
			reg.RecordEvent(evt, plan)
		}(i)
	}
	wg.Wait()

	h := reg.Handler()

	// Check /metrics Prometheus v0.0.4 output
	reqM := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	recM := httptest.NewRecorder()
	h.ServeHTTP(recM, reqM)
	if recM.Code != http.StatusOK {
		t.Fatalf("expected 200 on /metrics, got %d", recM.Code)
	}
	if ct := recM.Header().Get("Content-Type"); !strings.Contains(ct, "version=0.0.4") {
		t.Fatalf("unexpected Content-Type on /metrics: %s", ct)
	}
	body := recM.Body.String()
	for _, want := range []string{
		"sentinel_events_total 8",
		"sentinel_fast_path_total 4",
		`sentinel_verdict_total{verdict="malicious"} 4`,
		`sentinel_verdict_total{verdict="suspicious"} 0`,
		`sentinel_verdict_total{verdict="false_positive"} 4`,
		"sentinel_guardrail_overrides_total 4",
		"sentinel_llm_latency_ms_sum 100.000",
		"sentinel_llm_latency_ms_count 8",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics output missing %q:\n%s", want, body)
		}
	}

	// Check /healthz healthy (200)
	reqH := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	recH := httptest.NewRecorder()
	h.ServeHTTP(recH, reqH)
	if recH.Code != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", recH.Code)
	}
	var hz map[string]any
	if err := json.Unmarshal(recH.Body.Bytes(), &hz); err != nil {
		t.Fatalf("unmarshal healthz: %v", err)
	}
	if hz["status"] != "ok" || hz["sqlite"] != "ok" {
		t.Fatalf("unexpected healthz payload: %+v", hz)
	}

	// Check /healthz degraded (503) when SQLite ping fails
	dbBroken.Store(true)
	recFail := httptest.NewRecorder()
	h.ServeHTTP(recFail, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if recFail.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on degraded /healthz, got %d", recFail.Code)
	}
}

func TestMetricsHTTPServerCleanShutdown(t *testing.T) {
	reg := NewRegistry(func(context.Context) error { return nil })
	ctx, cancel := context.WithCancel(context.Background())
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	addr, errCh, err := StartServer(ctx, "127.0.0.1:0", reg, logger)
	if err != nil {
		t.Fatalf("StartServer failed: %v", err)
	}

	resp, err := http.Get("http://" + addr.String() + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from live /healthz, got %d", resp.StatusCode)
	}

	respM, err := http.Get("http://" + addr.String() + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics failed: %v", err)
	}
	_ = respM.Body.Close()
	if respM.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from live /metrics, got %d", respM.StatusCode)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("expected clean nil shutdown error, got %v", err)
	}
}
