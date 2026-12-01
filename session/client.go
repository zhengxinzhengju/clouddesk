package session

import (
	"encoding/json"
	"fmt"
	"time"
)

// DefaultClientTimeout bounds one client read.
const DefaultClientTimeout = 10 * time.Second

// Dial retry defaults (D-13): three attempts, 50 ms first backoff, doubling,
// with a 500 ms budget for the whole handshake sequence. A retry only makes
// sense for transient failures (the signaling server is still starting), so the
// budget is deliberately small.
const (
	DefaultDialAttempts   = 3
	DefaultDialBackoff    = 50 * time.Millisecond
	DefaultDialBudget     = 500 * time.Millisecond
	dialBackoffMultiplier = 2
)

// dialConfig is the resolved retry policy of one Dial call.
type dialConfig struct {
	attempts  int
	backoff   time.Duration
	totalWait time.Duration
}

// DialOption overrides the default retry policy.
type DialOption func(*dialConfig)

// WithDialAttempts sets the total number of attempts. n <= 0 disables retrying
// (exactly one attempt), which is the pre-D-13 behaviour.
func WithDialAttempts(n int) DialOption {
	return func(cfg *dialConfig) {
		if n <= 0 {
			cfg.attempts = 1
			return
		}
		cfg.attempts = n
	}
}

// WithDialBackoff sets the first backoff (each retry doubles it).
func WithDialBackoff(d time.Duration) DialOption {
	return func(cfg *dialConfig) {
		if d > 0 {
			cfg.backoff = d
		}
	}
}

// WithDialBudget caps the total time spent sleeping between attempts.
func WithDialBudget(d time.Duration) DialOption {
	return func(cfg *dialConfig) {
		if d > 0 {
			cfg.totalWait = d
		}
	}
}

// defaultDialConfig is the policy used by Dial when no option is given.
func defaultDialConfig() dialConfig {
	return dialConfig{attempts: DefaultDialAttempts, backoff: DefaultDialBackoff, totalWait: DefaultDialBudget}
}

// Client is a minimal signaling client for the demo, CLI tools and tests.
// The production desktop/web clients are built in later batches; both speak
// the same JSON envelope defined in signaling.go.
type Client struct {
	conn *wsClientConn
}

// Dial connects to a signaling server at addr (host:port) and upgrades /ws.
//
// Transient failures are retried with exponential backoff (D-13): 3 attempts,
// 50 ms, 100 ms, budget 500 ms by default. A failure that cannot be fixed by
// retrying (the HTTP handshake was answered with a non-101 status) is returned
// immediately so a bad certificate or a wrong path does not cost 500 ms.
func Dial(addr string, opts ...DialOption) (*Client, error) {
	cfg := defaultDialConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	var spent time.Duration
	var lastErr error
	backoff := cfg.backoff
	for attempt := 1; attempt <= cfg.attempts; attempt++ {
		conn, err := dialWS(addr, "/ws")
		if err == nil {
			return &Client{conn: conn}, nil
		}
		lastErr = err
		if attempt == cfg.attempts {
			break
		}
		if spent+backoff > cfg.totalWait {
			break // budget exhausted: fail fast instead of sleeping past it
		}
		time.Sleep(backoff)
		spent += backoff
		backoff *= dialBackoffMultiplier
	}
	return nil, fmt.Errorf("session: dial %q gave up after %d attempt(s): %w", addr, cfg.attempts, lastErr)
}

// Send encodes one envelope and writes it.
func (c *Client) Send(msgType string, payload any) error {
	frame, err := encodeEnvelope(msgType, payload)
	if err != nil {
		return err
	}
	return c.conn.WriteMessage(frame)
}

// Register sends a register message (carrying token when the server requires
// one) and waits for the acknowledgement.
func (c *Client) Register(role Role, instanceID, deviceName, token string) error {
	if err := c.Send(MsgRegister, RegisterRequest{
		Role:       role,
		InstanceID: instanceID,
		DeviceName: deviceName,
		Token:      token,
	}); err != nil {
		return err
	}
	var result RegisterResult
	if err := c.ReceiveType(MsgRegistered, &result); err != nil {
		return err
	}
	if result.Result != ResultOK {
		return fmt.Errorf("session: register rejected: %s", result.Message)
	}
	return nil
}

// Receive reads the next envelope with the default deadline.
func (c *Client) Receive() (string, json.RawMessage, error) {
	if err := c.conn.SetReadDeadline(time.Now().Add(DefaultClientTimeout)); err != nil {
		return "", nil, fmt.Errorf("session: client deadline: %w", err)
	}
	frame, err := c.conn.ReadMessage()
	if err != nil {
		return "", nil, fmt.Errorf("session: client read: %w", err)
	}
	return decodeEnvelope(frame)
}

// ReceiveType reads until want arrives (discarding intermediate frames) and
// decodes it into out when out is non-nil.
func (c *Client) ReceiveType(want string, out any) error {
	for i := 0; i < 32; i++ {
		msgType, payload, err := c.Receive()
		if err != nil {
			return err
		}
		if msgType != want {
			continue
		}
		if out == nil {
			return nil
		}
		return decodePayload(payload, out)
	}
	return fmt.Errorf("session: message %q not received", want)
}

// Close closes the connection.
func (c *Client) Close() error { return c.conn.Close() }
