package session

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestTURNCredentialHMAC(t *testing.T) {
	secret := "test-secret"
	issuer, err := NewTURNIssuer(secret, 300*time.Second, []string{"turn:127.0.0.1:3478"})
	if err != nil {
		t.Fatalf("NewTURNIssuer failed: %v", err)
	}
	fixed := time.Unix(1_700_000_000, 0)
	issuer.SetClock(func() time.Time { return fixed })

	creds, err := issuer.Issue("inst-42")
	if err != nil {
		t.Fatalf("Issue failed: %v", err)
	}
	wantUsername := "1700000300:inst-42" // expiry = now + ttl
	if creds.Username != wantUsername {
		t.Errorf("username = %q, want %q", creds.Username, wantUsername)
	}
	mac := hmac.New(sha1.New, []byte(secret))
	mac.Write([]byte(wantUsername))
	wantCredential := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if creds.Credential != wantCredential {
		t.Errorf("credential = %q, want %q", creds.Credential, wantCredential)
	}
	if creds.TTLSeconds != 300 {
		t.Errorf("ttl = %d, want 300", creds.TTLSeconds)
	}
	if len(creds.URLs) != 1 || creds.URLs[0] != "turn:127.0.0.1:3478" {
		t.Errorf("urls = %v", creds.URLs)
	}
}

func TestTURNCredentialsAreUniquePerExpiry(t *testing.T) {
	issuer, err := NewTURNIssuer("another-secret", time.Minute, nil)
	if err != nil {
		t.Fatalf("NewTURNIssuer failed: %v", err)
	}
	now := time.Unix(1_700_000_000, 0)
	issuer.SetClock(func() time.Time { return now })
	first, err := issuer.Issue("inst-1")
	if err != nil {
		t.Fatalf("Issue failed: %v", err)
	}
	now = now.Add(time.Minute)
	second, err := issuer.Issue("inst-1")
	if err != nil {
		t.Fatalf("Issue failed: %v", err)
	}
	if first.Username == second.Username || first.Credential == second.Credential {
		t.Errorf("credentials did not rotate: %+v vs %+v", first, second)
	}
	if !strings.HasSuffix(second.Username, ":inst-1") {
		t.Errorf("username %q lost the device suffix", second.Username)
	}
}

func TestTURNIssuerRequiresSecret(t *testing.T) {
	if _, err := NewTURNIssuer("", time.Minute, nil); err == nil {
		t.Error("empty TURN secret should be rejected")
	}
	if _, err := NewTURNIssuer("s", time.Minute, nil); err != nil {
		t.Fatalf("NewTURNIssuer failed: %v", err)
	} else if _, err := NewTURNIssuer("s", time.Minute, nil); err != nil {
		t.Fatal(err)
	}
	issuer, err := NewTURNIssuer("s", time.Minute, nil)
	if err != nil {
		t.Fatalf("NewTURNIssuer failed: %v", err)
	}
	if _, err := issuer.Issue(""); err == nil {
		t.Error("empty device id should be rejected")
	}
}
