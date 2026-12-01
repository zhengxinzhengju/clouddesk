// Command mgmt-server runs the CloudDesk management plane: REST API plus the
// web console served from a static directory.
//
// Security posture (R-4): tokens come from flags or the environment
// (CLOUDDESK_API_TOKEN / CLOUDDESK_ADMIN_TOKEN) and are never hard-coded.
// With no token configured the API stays open — dev mode — and the process
// says so loudly at startup.
//
// Durability (R-3): instance states and the requestId dedup table are appended
// to <data-dir>/state.jsonl and replayed on start, so a retried requestId
// cannot boot the same desktop twice after a restart.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/clouddesk/clouddesk/mgmt"
)

func main() {
	addr := flag.String("addr", envOr("CLOUDDESK_MGMT_ADDR", "127.0.0.1:8080"), "REST listen address")
	auditFile := flag.String("audit-file", envOr("CLOUDDESK_AUDIT_FILE", ""), "JSONL audit file (empty = memory only)")
	staticDir := flag.String("static-dir", envOr("CLOUDDESK_STATIC_DIR", "web"), "static assets directory served at /")
	sessionAddr := flag.String("session-addr", envOr("CLOUDDESK_SESSION_ADDR", ""), "signaling server address (shown to clients)")
	dataDir := flag.String("data-dir", envOr("CLOUDDESK_DATA_DIR", "./data"), "persistence directory (state.jsonl)")
	seed := flag.Int("seed", 3, "number of demo instances to pre-register when the store is empty")
	apiToken := flag.String("api-token", "", "API bearer token (fallback $CLOUDDESK_API_TOKEN; empty = dev mode, auth off)")
	adminToken := flag.String("admin-token", "", "admin bearer token for /api/audit (fallback $CLOUDDESK_ADMIN_TOKEN)")
	authDisabled := flag.Bool("auth-disabled", envBool("CLOUDDESK_AUTH_DISABLED"), "disable API authentication entirely (dev only)")
	corsAllowAll := flag.Bool("cors-allow-all", envBool("CLOUDDESK_CORS_ALLOW_ALL"), "echo CORS '*' for every origin (dev only)")
	flag.Parse()

	// Flags win over the environment (an explicitly empty flag falls back).
	authCfg := mgmt.AuthConfig{
		APIToken:   firstNonEmpty(*apiToken, os.Getenv("CLOUDDESK_API_TOKEN")),
		AdminToken: firstNonEmpty(*adminToken, os.Getenv("CLOUDDESK_ADMIN_TOKEN")),
		Disabled:   *authDisabled,
	}
	logSecurityPosture(authCfg, *corsAllowAll)

	store, err := mgmt.OpenJSONLStore(filepath.Join(*dataDir, "state.jsonl"), 0)
	if err != nil {
		log.Fatalf("mgmt-server: %v", err)
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			log.Printf("mgmt-server: flush store: %v", closeErr)
		}
	}()

	registry := mgmt.NewInstanceRegistry()
	registry.SetStore(store)
	power := mgmt.NewPowerManagerWithStore(registry, store, 0)

	report, err := mgmt.Recover(store, registry, power)
	if err != nil {
		log.Fatalf("mgmt-server: recover state: %v", err)
	}
	log.Printf("mgmt-server: replayed %q: %d instance(s), %d dedup command(s), %d interrupted, %d corrupted line(s) skipped",
		filepath.Join(*dataDir, "state.jsonl"), report.Instances, report.Commands,
		len(report.Interrupted), store.Skipped())

	audit, err := mgmt.NewAuditLog(mgmt.DefaultAuditCapacity, *auditFile)
	if err != nil {
		log.Fatalf("mgmt-server: %v", err)
	}
	defer func() { _ = audit.Close() }()

	if report.Instances == 0 {
		for i := 1; i <= *seed; i++ {
			if _, err := registry.Register(fmt.Sprintf("desk-%02d", i)); err != nil {
				log.Fatalf("mgmt-server: seed instance: %v", err)
			}
		}
		log.Printf("mgmt-server: empty store, seeded %d demo instances", *seed)
	}

	api, err := mgmt.NewAPIWithConfig(mgmt.APIConfig{
		StaticDir: *staticDir,
		CORS:      mgmt.CORSConfig{AllowAll: *corsAllowAll},
		Auth:      authCfg,
	}, registry, power, audit)
	if err != nil {
		log.Fatalf("mgmt-server: %v", err)
	}
	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("mgmt-server: listen %q: %v", *addr, err)
	}
	server := &http.Server{Handler: api.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if serveErr := server.Serve(listener); serveErr != nil && serveErr != http.ErrServerClosed {
			log.Printf("mgmt-server: serve stopped: %v", serveErr)
		}
	}()
	log.Printf("mgmt-server listening on http://%s (static %q, session %q, audit file %q, data dir %q)",
		listener.Addr(), *staticDir, *sessionAddr, *auditFile, *dataDir)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	sig := <-stop
	log.Printf("mgmt-server: received %s, shutting down", sig)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "shutdown error: %v\n", err)
		os.Exit(1)
	}
	log.Print("mgmt-server stopped")
}

// logSecurityPosture prints the effective security settings (and every WARN
// that an operator must not miss) before the listener opens.
func logSecurityPosture(cfg mgmt.AuthConfig, corsAllowAll bool) {
	switch {
	case !cfg.Enabled():
		log.Printf("WARN: 鉴权未启用（未设置 -api-token / CLOUDDESK_API_TOKEN 且未设置 admin 令牌）：所有 /api 路由对任意客户端开放，仅限开发环境")
	case cfg.AuditOnly():
		log.Printf("WARN: 仅配置了 AdminToken：/api/audit 需 AdminToken，其余 /api/* 一律 401（未配置 APIToken）")
	case cfg.AdminFallsBackToAPIToken():
		log.Printf("WARN: 未配置 AdminToken（-admin-token / CLOUDDESK_ADMIN_TOKEN）：/api/audit 退化为与 APIToken 同权")
	default:
		log.Printf("auth: API 与 audit 使用独立令牌（Bearer / X-API-Key）")
	}
	if corsAllowAll {
		log.Printf("WARN: CORS 全通配已启用（-cors-allow-all）：Access-Control-Allow-Origin 回显 *，仅限开发环境")
	} else {
		log.Printf("cors: 白名单 %s（端口按前缀匹配）", strings.Join(mgmt.DefaultCORSOrigins, ", "))
	}
}

// firstNonEmpty returns the first non-empty value after trimming spaces.
func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// envOr returns the environment value or the fallback.
func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

// envBool parses a boolean environment variable (false when unset/invalid).
func envBool(key string) bool {
	value, err := strconv.ParseBool(strings.TrimSpace(os.Getenv(key)))
	return err == nil && value
}
