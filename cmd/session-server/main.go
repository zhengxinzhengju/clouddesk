// Command session-server runs the CloudDesk signaling (session plane) server.
//
// Configuration comes from flags with environment fallbacks; the TURN shared
// secret is only ever read from CLOUDDESK_TURN_SECRET and never hard-coded.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/clouddesk/clouddesk/session"
)

func main() {
	addr := flag.String("addr", envOr("CLOUDDESK_SESSION_ADDR", "127.0.0.1:8443"), "signaling listen address")
	heartbeat := flag.Duration("heartbeat-timeout", 90*time.Second, "peer heartbeat timeout")
	turnTTL := flag.Duration("turn-ttl", 600*time.Second, "TURN credential lifetime")
	turnURLs := flag.String("turn-urls", envOr("CLOUDDESK_TURN_URLS", ""), "comma separated TURN URLs")
	maxSessions := flag.Int("max-sessions", session.DefaultMaxSessionsPerInstance, "max concurrent sessions per instance")
	authToken := flag.String("auth-token", "", "shared registration token (fallback $CLOUDDESK_SESSION_TOKEN; empty = dev mode)")
	registerTimeout := flag.Duration("register-timeout",
		envDuration("CLOUDDESK_REGISTER_TIMEOUT", session.DefaultRegisterTimeout),
		"how long a connection may stay unregistered before it is closed (fallback $CLOUDDESK_REGISTER_TIMEOUT)")
	maxPending := flag.Int("max-pending-conns",
		envInt("CLOUDDESK_MAX_PENDING_CONNS", session.DefaultMaxPendingConns),
		"max concurrent unregistered connections; beyond this the upgrade is refused with 503 (fallback $CLOUDDESK_MAX_PENDING_CONNS)")
	flag.Parse()

	secret := os.Getenv("CLOUDDESK_TURN_SECRET")
	if secret == "" {
		log.Fatal("session-server: CLOUDDESK_TURN_SECRET must be set (never hard-code the TURN secret)")
	}
	token := strings.TrimSpace(*authToken)
	if token == "" {
		token = strings.TrimSpace(os.Getenv("CLOUDDESK_SESSION_TOKEN"))
	}
	if token == "" {
		log.Printf("WARN: 注册鉴权未启用（未设置 -auth-token / CLOUDDESK_SESSION_TOKEN）：任何客户端都可 register，仅限开发环境")
	}

	cfg := session.Config{
		Addr:                   *addr,
		HeartbeatTimeout:       *heartbeat,
		TURNSSecret:            secret,
		TURNTTL:                *turnTTL,
		MaxSessionsPerInstance: *maxSessions,
		AuthToken:              token,
		RegisterTimeout:        *registerTimeout,
		MaxPendingConns:        *maxPending,
	}
	if *turnURLs != "" {
		cfg.TURNURLs = strings.Split(*turnURLs, ",")
	}
	server, err := session.NewServer(cfg)
	if err != nil {
		log.Fatalf("session-server: %v", err)
	}
	if err := server.Start(); err != nil {
		log.Fatalf("session-server: %v", err)
	}
	log.Printf("session-server listening on %s (heartbeat %s, TURN ttl %s, max sessions %d, register timeout %s, max pending conns %d)",
		server.Addr(), cfg.HeartbeatTimeout, cfg.TURNTTL, cfg.MaxSessionsPerInstance,
		cfg.RegisterTimeout, cfg.MaxPendingConns)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	sig := <-stop
	log.Printf("session-server: received %s, shutting down", sig)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		log.Printf("session-server: shutdown: %v", err)
		fmt.Fprintf(os.Stderr, "shutdown error: %v\n", err)
		os.Exit(1)
	}
	log.Print("session-server stopped")
}

// envOr returns the environment value or the fallback.
func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

// envDuration parses a duration environment variable (N-2); an unset or
// malformed value falls back so a typo cannot brick the listener.
func envDuration(key string, fallback time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(raw)
	if err != nil || parsed <= 0 {
		log.Printf("WARN: %s=%q is not a positive duration, using %s", key, raw, fallback)
		return fallback
	}
	return parsed
}

// envInt parses a positive int environment variable (N-2).
func envInt(key string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil || parsed <= 0 {
		log.Printf("WARN: %s=%q is not a positive integer, using %d", key, raw, fallback)
		return fallback
	}
	return parsed
}
