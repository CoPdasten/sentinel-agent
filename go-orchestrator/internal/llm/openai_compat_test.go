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

func TestOpenAICompatClientOpenRouterAndVLLM(t *testing.T) {
	var (
		gotAuth    string
		gotTitle   string
		gotPath    string
		captured   openAIChatRequest
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotTitle = r.Header.Get("X-Title")
		if err := json.NewDecoder(r.Body).Decode(&captured); err != nil {
			t.Fatalf("decode request: %v", err)
		}

		// Wrap JSON in markdown fences and use 95 percentage to verify normalization + fence stripping.
		content := "```json\n" +
			`{"verdict":"malicious","confidence":95,"severity":"critical","mitre_tactic":"Execution","reasoning":"Bash reverse shell","actions":[{"type":"kill_process","target":"bash","pid":6390,"process_name":"bash","reason":"Stop shell"}]}` +
			"\n```"
		_ = json.NewEncoder(w).Encode(openAIChatResponse{
			Choices: []struct {
				Message chatMessage `json:"message"`
			}{{Message: chatMessage{Role: "assistant", Content: content}}},
		})
	}))
	defer srv.Close()

	client := NewOpenAICompatClient("openrouter", srv.URL, "qwen/qwen-2.5-coder-7b-instruct", "sk-or-test")
	evt := protocol.SensorEvent{
		EventID:   "evt-or-1",
		EventType: "reverse_shell",
		SourceIP:  "45.142.212.61",
		DestPort:  4444,
	}

	dec, _, err := client.Analyze(context.Background(), evt, tools.EnrichedContext{})
	if err != nil {
		t.Fatalf("Analyze failed: %v", err)
	}
	if gotPath != "/chat/completions" {
		t.Fatalf("expected /chat/completions, got %s", gotPath)
	}
	if gotAuth != "Bearer sk-or-test" || gotTitle != "sentinel-agent" {
		t.Fatalf("missing OpenRouter headers: auth=%q title=%q", gotAuth, gotTitle)
	}
	if captured.ResponseFormat["type"] != "json_schema" {
		t.Fatalf("expected json_schema response_format, got %+v", captured.ResponseFormat)
	}
	if dec.Confidence != 0.95 || dec.Verdict != protocol.VerdictMalicious {
		t.Fatalf("unexpected parsed decision: %+v", dec)
	}
}
