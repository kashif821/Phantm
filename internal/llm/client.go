package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	defaultLLMTimeout = 45 * time.Second
	maxLLMBodyBytes   = 2 << 20
	maxRetryBackoff   = 4 * time.Second
)

type Client struct {
	HTTPClient *http.Client
	MaxRetries int
	Sleep      func(context.Context, time.Duration) error
}

func NewClient() *Client {
	return &Client{
		HTTPClient: &http.Client{Timeout: defaultLLMTimeout},
		MaxRetries: 2,
	}
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatRequest struct {
	Model    string        `json:"model"`
	Messages []chatMessage `json:"messages"`
}

type chatResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
}

func (c *Client) Complete(ctx context.Context, systemPrompt, userPrompt, model string) (string, error) {
	provider, modelID, err := ParseModel(model)
	if err != nil {
		return "", err
	}
	apiKey, err := provider.APIKey()
	if err != nil {
		return "", err
	}
	endpoint, err := provider.Endpoint()
	if err != nil {
		return "", err
	}

	payload, err := json.Marshal(chatRequest{
		Model: modelID,
		Messages: []chatMessage{
			{Role: "system", Content: systemPrompt},
			{Role: "user", Content: userPrompt},
		},
	})
	if err != nil {
		return "", err
	}

	attempts := c.MaxRetries + 1
	if attempts < 1 {
		attempts = 1
	}
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			if err := c.sleep(ctx, retryDelay(attempt)); err != nil {
				return "", err
			}
		}

		body, status, err := c.send(ctx, endpoint, apiKey, payload)
		if err == nil {
			switch {
			case status >= 200 && status < 300:
				return parseChatResponse(body)
			case status == http.StatusUnauthorized || status == http.StatusForbidden:
				return "", fmtAuthError(provider.Name, provider.EnvKey)
			case status == http.StatusTooManyRequests:
				lastErr = wrapErr(ErrRateLimit, "rate limit hit for "+provider.Name+" — check your plan")
			case status >= 500:
				lastErr = wrapErr(ErrNetwork, fmt.Sprintf("provider API error (status %d)", status))
			default:
				return "", wrapErr(ErrBadRequest, fmt.Sprintf("provider rejected the model request (status %d)", status))
			}
		} else if isRetryable(err) {
			lastErr = err
		} else {
			return "", err
		}
	}
	if lastErr == nil {
		lastErr = errors.New("request failed")
	}
	return "", lastErr
}

func (c *Client) send(ctx context.Context, endpoint, apiKey string, body []byte) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, 0, wrapErr(ErrNetwork, "build LLM request failed")
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultLLMTimeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
			return nil, 0, wrapErr(ErrTimeout, "LLM provider timed out")
		}
		if errors.Is(err, context.Canceled) {
			return nil, 0, err
		}
		return nil, 0, wrapErr(ErrNetwork, "network error calling LLM provider")
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxLLMBodyBytes+1))
	if err != nil {
		return nil, resp.StatusCode, wrapErr(ErrNetwork, "read LLM response failed")
	}
	if len(respBody) > maxLLMBodyBytes {
		return nil, resp.StatusCode, wrapErr(ErrInvalidResponse, "LLM response too large")
	}
	return respBody, resp.StatusCode, nil
}

func parseChatResponse(body []byte) (string, error) {
	var parsed chatResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", wrapErr(ErrInvalidResponse, "decode LLM response failed")
	}
	if len(parsed.Choices) == 0 {
		return "", wrapErr(ErrEmptyResponse, "model returned an empty response (likely tripped a safety filter)")
	}
	content := parsed.Choices[0].Message.Content
	if strings.TrimSpace(content) == "" {
		return "", wrapErr(ErrEmptyResponse, "model returned an empty response (likely tripped a safety filter)")
	}
	return content, nil
}

func (c *Client) sleep(ctx context.Context, delay time.Duration) error {
	if c.Sleep != nil {
		return c.Sleep(ctx, delay)
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func retryDelay(attempt int) time.Duration {
	base := time.Duration(1<<attempt) * 500 * time.Millisecond
	if base > maxRetryBackoff {
		base = maxRetryBackoff
	}
	return base + time.Duration(rand.IntN(250))*time.Millisecond
}

func isRetryable(err error) bool {
	return errors.Is(err, ErrNetwork) || errors.Is(err, ErrTimeout) || errors.Is(err, ErrRateLimit)
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func wrapErr(kind error, message string) error {
	return &wrappedError{kind: kind, message: message}
}

type wrappedError struct {
	kind    error
	message string
}

func (e *wrappedError) Error() string { return e.message }
func (e *wrappedError) Unwrap() error { return e.kind }

func fmtAuthError(providerName, envKey string) error {
	message := "authentication failed for " + providerName + " — check your " + envKey + " in ~/.phantm/.env"
	return wrapErr(ErrAuth, message)
}
