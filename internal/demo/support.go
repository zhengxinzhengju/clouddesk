package demo

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
)

// timelineLine is one deferred narration line produced by a sub-demo.
type timelineLine struct {
	kind   string
	detail string
}

// powerReply mirrors the REST power response.
type powerReply struct {
	Accepted         bool   `json:"accepted"`
	RequestID        string `json:"requestId"`
	State            string `json:"state"`
	IdempotentReplay bool   `json:"idempotentReplay"`
	Message          string `json:"message"`
}

// stateReply mirrors the REST state responses.
type stateReply struct {
	State   string `json:"state"`
	Message string `json:"message"`
}

// postPower issues one power command through the REST API.
func postPower(ctx context.Context, base, instanceID, action, requestID string) (powerReply, error) {
	url := fmt.Sprintf("%s/api/instances/%s/power", base, instanceID)
	body := map[string]string{"action": action, "requestId": requestID}
	status, data, err := postJSON(ctx, url, body)
	if err != nil {
		return powerReply{}, fmt.Errorf("demo: power %s %s: %w", action, instanceID, err)
	}
	var reply powerReply
	if err := json.Unmarshal(data, &reply); err != nil {
		return powerReply{}, fmt.Errorf("demo: decode power reply: %w", err)
	}
	if status != http.StatusOK {
		return reply, fmt.Errorf("demo: power %s rejected (%d): %s", action, status, reply.Message)
	}
	return reply, nil
}

// postAction issues one state action (agent-ready / shutdown-complete).
func postAction(ctx context.Context, base, instanceID, action string) (stateReply, error) {
	url := fmt.Sprintf("%s/api/instances/%s/%s", base, instanceID, action)
	status, data, err := postJSON(ctx, url, map[string]string{})
	if err != nil {
		return stateReply{}, fmt.Errorf("demo: %s %s: %w", action, instanceID, err)
	}
	var reply stateReply
	if err := json.Unmarshal(data, &reply); err != nil {
		return stateReply{}, fmt.Errorf("demo: decode %s reply: %w", action, err)
	}
	if status != http.StatusOK {
		return reply, fmt.Errorf("demo: %s rejected (%d): %s", action, status, reply.Message)
	}
	return reply, nil
}

// postJSON posts a JSON body and returns the status plus response bytes.
func postJSON(ctx context.Context, url string, payload any) (int, []byte, error) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, fmt.Errorf("demo: marshal request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(encoded))
	if err != nil {
		return 0, nil, fmt.Errorf("demo: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Actor", "demo")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("demo: post %s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("demo: read response: %w", err)
	}
	return resp.StatusCode, data, nil
}

// randomSecret generates an ephemeral TURN secret (never hard-coded).
func randomSecret() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("demo: generate TURN secret: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// writeDemoFile writes deterministic demo bytes and returns their SHA-256.
func writeDemoFile(path string, size int) (string, error) {
	data := make([]byte, size)
	for i := range data {
		data[i] = byte((i*37 + 11) % 251)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return "", fmt.Errorf("demo: write demo file: %w", err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// digestOf returns the SHA-256 hex digest of a file.
func digestOf(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("demo: open %q: %w", path, err)
	}
	defer func() { _ = file.Close() }()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return "", fmt.Errorf("demo: hash %q: %w", path, err)
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

