package ollama

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

type Client struct {
	BaseURL    string
	HTTPClient *http.Client
}

type Options struct {
	Temperature   float64 `json:"temperature"`
	Seed          int     `json:"seed"`
	TopP          float64 `json:"top_p"`
	TopK          int     `json:"top_k"`
	NumPredict    int     `json:"num_predict"`
	NumCtx        int     `json:"num_ctx"`
	RepeatPenalty float64 `json:"repeat_penalty"`
}

type GenerateRequest struct {
	Model     string   `json:"model"`
	Prompt    string   `json:"prompt"`
	System    string   `json:"system,omitempty"`
	Stream    bool     `json:"stream"`
	KeepAlive string   `json:"keep_alive,omitempty"`
	Options   *Options `json:"options,omitempty"`
	Format    any      `json:"format,omitempty"`
}

type GenerateResponse struct {
	Model              string `json:"model"`
	Response           string `json:"response"`
	Thinking           string `json:"thinking"`
	Done               bool   `json:"done"`
	DoneReason         string `json:"done_reason"`
	TotalDuration      int64  `json:"total_duration"`
	LoadDuration       int64  `json:"load_duration"`
	PromptEvalCount    int    `json:"prompt_eval_count"`
	PromptEvalDuration int64  `json:"prompt_eval_duration"`
	EvalCount          int    `json:"eval_count"`
	EvalDuration       int64  `json:"eval_duration"`
}

type GeneratedCode struct {
	Code string `json:"code"`
}

var CodeResponseSchema = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"code": map[string]any{
			"type": "string",
		},
	},
	"required":             []string{"code"},
	"additionalProperties": false,
}

func (r *GenerateResponse) GetCode() (string, error) {
	var generated GeneratedCode

	err := json.Unmarshal([]byte(r.Response), &generated)

	if err != nil {
		return "", fmt.Errorf(
			"failed to parse generated code: %w", err,
		)
	}

	return generated.Code, nil
}

func NewClient(baseURL string) *Client {
	return &Client{
		BaseURL: baseURL,
		HTTPClient: &http.Client{
			Timeout: 10 * time.Minute,
		},
	}
}

func (c *Client) Generate(
	ctx context.Context,
	request GenerateRequest,
) (*GenerateResponse, error) {

	request.Stream = false

	payload, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		c.BaseURL+"/api/generate",
		bytes.NewReader(payload),
	)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf(
			"ollama returned %d: %s",
			resp.StatusCode,
			string(body),
		)
	}

	var result GenerateResponse

	if err := json.NewDecoder(resp.Body).
		Decode(&result); err != nil {
		return nil, err
	}

	if !result.Done {
		return nil, fmt.Errorf("incomplete generation")
	}

	return &result, nil
}

func (r GenerateResponse) TokensPerSecond() float64 {
	if r.EvalDuration == 0 {
		return 0
	}

	return float64(r.EvalCount) /
		(time.Duration(r.EvalDuration).Seconds())
}
