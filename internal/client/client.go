// Package client talks to the Vigrix backend's agent API (/api/agent/v1).
// Outbound HTTPS only; the agent never listens for connections.
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"time"

	"github.com/solactivy/vigrix-agent/internal/protocol"
	"github.com/solactivy/vigrix-agent/internal/version"
)

const apiPath = "/api/agent/v1"

// ErrUnknownDevice: the backend no longer knows this device (removed in
// Vigrix, or re-enrolled elsewhere). The agent stops; reinstalling fixes it.
var ErrUnknownDevice = errors.New("Vigrix no longer knows this device (its agent was removed or reinstalled elsewhere) — reinstall to enroll it again")

// APIError is the backend's { error, message } answer.
type APIError struct {
	Status  int
	Code    string `json:"error"`
	Message string `json:"message"`
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("%s (HTTP %d, %s)", e.Message, e.Status, e.Code)
	}
	return fmt.Sprintf("HTTP %d", e.Status)
}

type Client struct {
	base   string
	secret string
	http   *http.Client
}

// New: base is the checked server address (config.CheckServer); secret may
// be empty for enrollment.
func New(base, secret string) *Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	return &Client{
		base:   base,
		secret: secret,
		http: &http.Client{
			Timeout:   60 * time.Second,
			Transport: tr,
			// No redirects: the agent talks to the address it was installed with, nowhere else.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

func (c *Client) Enroll(ctx context.Context, r protocol.EnrollRequest) (protocol.EnrollResponse, error) {
	var out protocol.EnrollResponse
	err := c.do(ctx, http.MethodPost, "/enroll", r, &out)
	return out, err
}

func (c *Client) Heartbeat(ctx context.Context, r protocol.HeartbeatRequest) (protocol.HeartbeatResponse, error) {
	var out protocol.HeartbeatResponse
	err := c.do(ctx, http.MethodPost, "/heartbeat", r, &out)
	return out, err
}

func (c *Client) Report(ctx context.Context, r protocol.ChecksRequest) (protocol.ChecksResponse, error) {
	var out protocol.ChecksResponse
	err := c.do(ctx, http.MethodPost, "/checks", r, &out)
	return out, err
}

// Events sends what happened since the last batch.
func (c *Client) Events(ctx context.Context, r protocol.EventsRequest) (protocol.EventsResponse, error) {
	var out protocol.EventsResponse
	err := c.do(ctx, http.MethodPost, "/events", r, &out)
	return out, err
}

// fixID: what Vigrix's fix ids look like. An id is put in a URL path, so
// anything else is refused rather than escaped.
var fixID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// StartFix tells Vigrix the agent begins an offered fix. Once per fix.
func (c *Client) StartFix(ctx context.Context, id string) error {
	if !fixID.MatchString(id) {
		return fmt.Errorf("not a fix id: %q", id)
	}
	return c.do(ctx, http.MethodPost, "/fixes/"+id+"/start", struct{}{}, nil)
}

// FixResult reports how a started fix went. Once per fix.
func (c *Client) FixResult(ctx context.Context, id string, r protocol.FixResultRequest) error {
	if !fixID.MatchString(id) {
		return fmt.Errorf("not a fix id: %q", id)
	}
	return c.do(ctx, http.MethodPost, "/fixes/"+id+"/result", r, nil)
}

// Unenroll tells Vigrix the agent is being uninstalled: the secret stops working.
func (c *Client) Unenroll(ctx context.Context) error {
	return c.do(ctx, http.MethodDelete, "/self", nil, nil)
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+apiPath+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "vigrix-agent/"+version.Version)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return err
	}
	if res.StatusCode >= 300 {
		e := &APIError{Status: res.StatusCode}
		_ = json.Unmarshal(raw, e) // a non-JSON error page keeps just the status
		if res.StatusCode == http.StatusUnauthorized && e.Code == "unknown_device" {
			return ErrUnknownDevice
		}
		return e
	}
	if out == nil || len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("unexpected answer from %s (HTTP %d): %w", c.base, res.StatusCode, err)
	}
	return nil
}
