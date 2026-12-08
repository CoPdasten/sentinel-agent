package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"sentinel-agent/go-orchestrator/internal/protocol"
	"sentinel-agent/go-orchestrator/internal/tools"
)

func TestOllamaClientStructuredOutputRequestAndParse(t *testing.T) {
	var capturedReq chatRequest

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []map[string]string{{"name": "qwen2.5-coder:7b"}},
			})
		case "/api/chat":
			if err := json.NewDecoder(r.Body).Decode(&capturedReq); err != nil {
				t.Fatalf("decode chat request: %v", err)
			}
			decisionJSON, _ := json.Marshal(Decision{
				Verdict:     protocol.VerdictMalicious,
				Confidence:  0.97,
				Severity:    protocol.SeverityCritical,
				MitreTactic: "Execution",
				Reasoning:   "Reverse shell spawned by nginx",
				Actions: []ProposedAction{
					{
						Type:        protocol.ActionKillProcess,
						Target:      "bash",
						PID:         6390,
						ProcessName: "bash",
						Reason:      "Kill reverse shell",
					},
				},
			})
			_ = json.NewEncoder(w).Encode(chatResponse{
				Message: chatMessage{
					Role:    "assistant",
					Content: string(decisionJSON),
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := NewOllamaClient(srv.URL, DefaultModel)

	ok, err := client.CheckHealth(context.Background())
	if err != nil || !ok {
		t.Fatalf("expected CheckHealth true, got ok=%v err=%v", ok, err)
	}

	evt := protocol.SensorEvent{
		EventID:   "evt-ollama-test",
		SourceIP:  "45.142.212.61",
		EventType: "reverse_shell",
	}
	dec, _, err := client.Analyze(context.Background(), evt, tools.EnrichedContext{})
	if err != nil {
		t.Fatalf("Analyze failed: %v", err)
	}

	if capturedReq.Model != DefaultModel || capturedReq.Stream {
		t.Fatalf("unexpected request metadata: model=%s stream=%v", capturedReq.Model, capturedReq.Stream)
	}
	if capturedReq.Format["type"] != "object" {
		t.Fatalf("expected strict JSON schema format object, got %+v", capturedReq.Format)
	}
	if dec.Verdict != protocol.VerdictMalicious || dec.Confidence != 0.97 || len(dec.Actions) != 1 {
		t.Fatalf("unexpected parsed decision: %+v", dec)
	}

	// Verify 0-100 percentage confidence normalization.
	norm := Decision{
		Verdict:    protocol.VerdictMalicious,
		Severity:   protocol.SeverityHigh,
		Confidence: 95,
		Actions:    []ProposedAction{{Type: protocol.ActionAlertOnly, Target: "10.0.2.87"}},
	}
	if err := validateDecision(&norm); err != nil {
		t.Fatalf("expected 95 confidence to normalize, got err=%v", err)
	}
	if norm.Confidence != 0.95 {
		t.Fatalf("expected normalized confidence 0.95, got %.2f", norm.Confidence)
	}
}
