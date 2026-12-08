package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"sentinel-agent/go-orchestrator/internal/protocol"
	"sentinel-agent/go-orchestrator/internal/tools"
)

// OpenAICompatClient supports OpenRouter, vLLM, and OpenAI-compatible /v1/chat/completions APIs.
type OpenAICompatClient struct {
	Provider   string
	BaseURL    string
	Model      string
	APIKey     string
	HTTPClient *http.Client
}

// NewOpenAICompatClient constructs a client for openrouter, vllm, or openai endpoints.
func NewOpenAICompatClient(provider, baseURL, model, apiKey string) *OpenAICompatClient {
	p := strings.ToLower(strings.TrimSpace(provider))
	if p == "" {
		p = "openai"
	}
	if baseURL == "" {
		switch p {
		case "openrouter":
			baseURL = "https://openrouter.ai/api/v1"
		case "vllm":
			baseURL = "http://localhost:8000/v1"
		default:
			baseURL = "https://api.openai.com/v1"
		}
	}
	if model == "" {
		switch p {
		case "openrouter":
			model = "qwen/qwen-2.5-coder-7b-instruct"
		default:
			model = DefaultModel
		}
	}
	return &OpenAICompatClient{
		Provider: p,
		BaseURL:  strings.TrimRight(baseURL, "/"),
		Model:    model,
		APIKey:   strings.TrimSpace(apiKey),
		HTTPClient: &http.Client{
			Timeout: 120 * time.Second,
		},
	}
}

type openAIChatRequest struct {
	Model          string         `json:"model"`
	Messages       []chatMessage  `json:"messages"`
	Temperature    float64        `json:"temperature"`
	MaxTokens      int            `json:"max_tokens"`
	ResponseFormat map[string]any `json:"response_format"`
}

type openAIChatResponse struct {
	Choices []struct {
		Message chatMessage `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

// Analyze calls /v1/chat/completions with strict JSON schema response_format.
func (c *OpenAICompatClient) Analyze(ctx context.Context, evt protocol.SensorEvent, enriched tools.EnrichedContext) (Decision, time.Duration, error) {
	start := time.Now()

	userJSON, err := buildCompactPromptPayload(evt, enriched)
	if err != nil {
		return Decision{}, time.Since(start), fmt.Errorf("marshal prompt payload: %w", err)
	}

	reqBody := openAIChatRequest{
		Model: c.Model,
		Messages: []chatMessage{
			{Role: "system", Content: socSystemPrompt()},
			{Role: "user", Content: string(userJSON)},
		},
		Temperature: 0.0,
		MaxTokens:   256,
		ResponseFormat: map[string]any{
			"type": "json_schema",
			"json_schema": map[string]any{
				"name":   "soc_decision",
				"strict": true,
				"schema": decisionJSONSchema(),
			},
		},
	}

	rawReq, err := json.Marshal(reqBody)
	if err != nil {
		return Decision{}, time.Since(start), fmt.Errorf("marshal request: %w", err)
	}

	endpoint := c.BaseURL + "/chat/completions"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawReq))
	if err != nil {
		return Decision{}, time.Since(start), err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	if c.Provider == "openrouter" {
		req.Header.Set("HTTP-Referer", "https://github.com/sentinel-agent/local")
		req.Header.Set("X-Title", "sentinel-agent")
	}

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return Decision{}, time.Since(start), fmt.Errorf("%s request failed: %w", c.Provider, err)
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return Decision{}, time.Since(start), fmt.Errorf("read %s response: %w", c.Provider, err)
	}
	if resp.StatusCode != http.StatusOK {
		return Decision{}, time.Since(start), fmt.Errorf("%s status %d: %s", c.Provider, resp.StatusCode, strings.TrimSpace(string(bodyBytes)))
	}

	var parsed openAIChatResponse
	if err := json.Unmarshal(bodyBytes, &parsed); err != nil {
		return Decision{}, time.Since(start), fmt.Errorf("decode %s envelope: %w", c.Provider, err)
	}
	if parsed.Error != nil && parsed.Error.Message != "" {
		return Decision{}, time.Since(start), fmt.Errorf("%s error: %s", c.Provider, parsed.Error.Message)
	}
	if len(parsed.Choices) == 0 {
		return Decision{}, time.Since(start), fmt.Errorf("%s returned empty choices", c.Provider)
	}

	dec, err := parseDecisionContent(parsed.Choices[0].Message.Content)
	if err != nil {
		return Decision{}, time.Since(start), err
	}
	return dec, time.Since(start), nil
}
