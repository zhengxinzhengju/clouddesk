package session

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"time"
)

// DefaultTURNTTL is the default lifetime of issued TURN credentials.
const DefaultTURNTTL = 600 * time.Second

// TURNCredentials is the temporary relay credential bundle handed to clients
// right after registration.
type TURNCredentials struct {
	Username   string   `json:"username"`
	Credential string   `json:"credential"`
	TTLSeconds int      `json:"ttlSeconds"`
	URLs       []string `json:"urls,omitempty"`
}

// TURNIssuer issues time-limited TURN credentials using the Coturn REST API
// ("static-auth-secret") scheme:
//
//	username   = "<expiryUnixTimestamp>:<deviceID>"
//	credential = base64(HMAC-SHA1(secret, username))
//
// The shared secret is injected from configuration and never hard-coded; TTL
// defaults to DefaultTURNTTL (600s).
type TURNIssuer struct {
	secret []byte
	ttl    time.Duration
	urls   []string
	now    func() time.Time
}

// NewTURNIssuer builds an issuer. The secret must be non-empty.
func NewTURNIssuer(secret string, ttl time.Duration, urls []string) (*TURNIssuer, error) {
	if secret == "" {
		return nil, fmt.Errorf("session: TURN secret must not be empty")
	}
	if ttl <= 0 {
		ttl = DefaultTURNTTL
	}
	return &TURNIssuer{secret: []byte(secret), ttl: ttl, urls: append([]string(nil), urls...), now: time.Now}, nil
}

// SetClock replaces the issuer clock (tests).
func (i *TURNIssuer) SetClock(now func() time.Time) {
	if now != nil {
		i.now = now
	}
}

// Issue returns fresh credentials for one device.
func (i *TURNIssuer) Issue(deviceID string) (TURNCredentials, error) {
	if deviceID == "" {
		return TURNCredentials{}, fmt.Errorf("session: TURN credential requires a device id")
	}
	expiry := i.now().Add(i.ttl).Unix()
	username := fmt.Sprintf("%d:%s", expiry, deviceID)
	mac := hmac.New(sha1.New, i.secret)
	mac.Write([]byte(username))
	return TURNCredentials{
		Username:   username,
		Credential: base64.StdEncoding.EncodeToString(mac.Sum(nil)),
		TTLSeconds: int(i.ttl / time.Second),
		URLs:       append([]string(nil), i.urls...),
	}, nil
}
