package session

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultSweepInterval is how often the heartbeat sweeper runs.
const DefaultSweepInterval = 5 * time.Second

// Connection hardening defaults (S-3).
const (
	// DefaultRegisterTimeout is how long a connection may stay unregistered
	// before the sweeper closes it. An unregistered peer occupies a goroutine
	// and a file descriptor but is invisible to the device registry, so the
	// heartbeat sweep cannot see it.
	DefaultRegisterTimeout = 10 * time.Second
	// DefaultMaxPendingConns caps how many unregistered connections may exist
	// at once, so a flood of half-open clients cannot exhaust the process.
	DefaultMaxPendingConns = 128
)

// Config configures the signaling server.
type Config struct {
	// Addr is the listen address (Start); empty means 127.0.0.1:8080.
	Addr string
	// HeartbeatTimeout is how long a peer may stay silent (default 90s).
	HeartbeatTimeout time.Duration
	// SweepInterval is the heartbeat scan period (default derived from the
	// timeout, capped at DefaultSweepInterval).
	SweepInterval time.Duration
	// TURNSSecret is the shared Coturn static-auth secret (required).
	TURNSSecret string
	// TURNTTL is the credential lifetime (default 600s).
	TURNTTL time.Duration
	// TURNURLs are the relay URIs advertised to clients.
	TURNURLs []string
	// MaxSessionsPerInstance bounds concurrent sessions (default 4).
	MaxSessionsPerInstance int
	// StateProvider gates joins on instance readiness (default allow-all).
	StateProvider StateProvider
	// StateReporter receives session lifecycle events (default no-op).
	StateReporter StateReporter
	// AuthToken is the shared secret a register message must carry. Empty
	// disables registration authentication (dev mode) — see R-4: without it
	// anyone who reaches /ws can impersonate an instance and receive the relay
	// traffic of its sessions.
	AuthToken string
	// RegisterTimeout bounds how long a connection may stay unregistered
	// (default 10s, S-3).
	RegisterTimeout time.Duration
	// MaxPendingConns caps concurrent unregistered connections (default 128,
	// S-3). A connection beyond the cap is refused with 503 before upgrade.
	MaxPendingConns int
	// OnOffline observes dropped connections (optional, for metrics/audit).
	OnOffline func(info PeerInfo, reason string)
}

// withDefaults fills unset fields.
func (c Config) withDefaults() Config {
	if c.Addr == "" {
		c.Addr = "127.0.0.1:8080"
	}
	if c.HeartbeatTimeout <= 0 {
		c.HeartbeatTimeout = DefaultHeartbeatTimeout
	}
	if c.SweepInterval <= 0 {
		sweep := c.HeartbeatTimeout / 3
		if sweep > DefaultSweepInterval || sweep <= 0 {
			sweep = DefaultSweepInterval
		}
		if sweep < 20*time.Millisecond {
			sweep = 20 * time.Millisecond
		}
		c.SweepInterval = sweep
	}
	if c.TURNTTL <= 0 {
		c.TURNTTL = DefaultTURNTTL
	}
	if c.MaxSessionsPerInstance <= 0 {
		c.MaxSessionsPerInstance = DefaultMaxSessionsPerInstance
	}
	c.AuthToken = strings.TrimSpace(c.AuthToken)
	if c.RegisterTimeout <= 0 {
		c.RegisterTimeout = DefaultRegisterTimeout
	}
	if c.MaxPendingConns <= 0 {
		c.MaxPendingConns = DefaultMaxPendingConns
	}
	return c
}

// Server is the WSS signaling server: registration, heartbeat, join, SDP/ICE
// relay and TURN credential issuance.
type Server struct {
	cfg      Config
	registry *DeviceRegistry
	coord    *Coordinator
	turn     *TURNIssuer
	mux      *http.ServeMux
	httpSrv  *http.Server

	seq   atomic.Uint64
	mu    sync.Mutex
	peers map[uint64]*peer
	// closing is set under mu by Shutdown (P-1). Every wg.Add and every
	// peers-map insertion happens under the same mutex only after reading
	// closing == false, so the adds are ordered before Shutdown's wg.Wait and
	// can never race it — http.Server.Shutdown does not wait for hijacked
	// connections, which is exactly how an in-flight /ws handler used to slip
	// past it.
	closing bool
	// pendingReserved counts pre-registration slots reserved for handshakes
	// currently upgrading (P-2): the cap check and the reservation are atomic
	// under mu, so concurrent handshakes cannot overshoot MaxPendingConns
	// while their peers are not yet in the map.
	pendingReserved int
	listener        net.Listener
	stop            chan struct{}
	stopOnce        sync.Once
	sweepOne        sync.Once
	wg              sync.WaitGroup
}

// NewServer validates the configuration and builds the server.
func NewServer(cfg Config) (*Server, error) {
	cfg = cfg.withDefaults()
	turnIssuer, err := NewTURNIssuer(cfg.TURNSSecret, cfg.TURNTTL, cfg.TURNURLs)
	if err != nil {
		return nil, err
	}
	registry := NewDeviceRegistry(cfg.HeartbeatTimeout)
	coordinator := NewCoordinator(registry, cfg.MaxSessionsPerInstance, cfg.StateProvider, cfg.StateReporter)
	server := &Server{
		cfg:      cfg,
		registry: registry,
		coord:    coordinator,
		turn:     turnIssuer,
		peers:    make(map[uint64]*peer),
		stop:     make(chan struct{}),
	}
	registry.OnOffline(func(info PeerInfo, reason string) {
		if info.Role == RoleInstance && info.InstanceID != "" {
			coordinator.InstanceOffline(info.InstanceID)
		} else if info.Seq != 0 {
			coordinator.HandleDisconnect(info.Seq)
		}
		if server.cfg.OnOffline != nil {
			server.cfg.OnOffline(info, reason)
		}
	})
	mux := http.NewServeMux()
	mux.HandleFunc("/ws", server.handleWS)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	server.mux = mux
	server.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	return server, nil
}

// Handler exposes the HTTP handler (httptest-friendly).
//
// D-7: it also starts the heartbeat sweeper on first use (idempotently), so an
// embedded deployment that only serves Handler() — never calling Start() —
// still drops silent peers instead of leaking them forever. Shutdown stops the
// sweeper through the same stop channel used by Start.
func (s *Server) Handler() http.Handler {
	s.startSweeper()
	return s.mux
}

// startSweeper launches the sweep loop exactly once.
func (s *Server) startSweeper() {
	s.sweepOne.Do(func() {
		s.mu.Lock()
		closing := s.closing
		if !closing {
			// Counted under the mutex that also guards the closing flag, so
			// Shutdown's wg.Wait can never race this Add (P-1).
			s.wg.Add(1)
		}
		s.mu.Unlock()
		if closing {
			// Shutdown already ran; never starting the sweeper is correct.
			return
		}
		go s.sweepLoop()
	})
}

// Start binds the listen address and serves in the background.
func (s *Server) Start() error {
	listener, err := net.Listen("tcp", s.cfg.Addr)
	if err != nil {
		return fmt.Errorf("session: listen on %q: %w", s.cfg.Addr, err)
	}
	s.listener = listener
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		if err := s.httpSrv.Serve(listener); err != nil && err != http.ErrServerClosed {
			// Serving stops on Shutdown; other errors have nowhere to go.
			_ = err
		}
	}()
	s.startSweeper()
	return nil
}

// Addr returns the effective listen address.
func (s *Server) Addr() string {
	if s.listener != nil {
		return s.listener.Addr().String()
	}
	return s.cfg.Addr
}

// Registry exposes the online device registry.
func (s *Server) Registry() *DeviceRegistry { return s.registry }

// Coordinator exposes the session coordinator.
func (s *Server) Coordinator() *Coordinator { return s.coord }

// Shutdown stops accepting connections, closes every peer and waits for the
// goroutines to drain.
//
// P-1 ordering: the closing flag goes up under mu first, so no handleWS (or
// startSweeper) can pass admission or add to the wait group after this point
// — every such Add reads closing == false under the same mutex, which orders
// it before this write and therefore before the wg.Wait below. Without this,
// an in-flight /ws handshake (invisible to http.Server.Shutdown once
// hijacked) could add to the wait group concurrently with the drain, racing
// the WaitGroup and letting Shutdown return with live connection goroutines.
func (s *Server) Shutdown(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	s.closing = true
	s.mu.Unlock()
	s.stopOnce.Do(func() { close(s.stop) })
	var httpErr error
	if s.listener != nil {
		httpErr = s.httpSrv.Shutdown(ctx)
	}
	s.mu.Lock()
	peers := make([]*peer, 0, len(s.peers))
	for _, p := range s.peers {
		peers = append(peers, p)
	}
	s.mu.Unlock()
	for _, p := range peers {
		_ = p.Close("server shutdown")
		s.registry.Unregister(p.seq, "server shutdown")
	}
	drained := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(drained)
	}()
	select {
	case <-drained:
	case <-ctx.Done():
		return fmt.Errorf("session: shutdown wait: %w", ctx.Err())
	}
	if httpErr != nil && httpErr != http.ErrServerClosed {
		return fmt.Errorf("session: http shutdown: %w", httpErr)
	}
	return nil
}

// sweepLoop periodically drops silent peers and unregistered connections.
func (s *Server) sweepLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.cfg.SweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-ticker.C:
			s.registry.Sweep()
			s.reapUnregistered()
		}
	}
}

// pendingCount returns how many connections have not registered yet.
func (s *Server) pendingCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pendingCountLocked()
}

// pendingCountLocked counts the pre-registration peers in the map; caller
// holds mu. In-flight handshakes are not in the map yet and are tracked by
// pendingReserved instead (P-2).
func (s *Server) pendingCountLocked() int {
	pending := 0
	for _, p := range s.peers {
		if p.Info().Role == "" {
			pending++
		}
	}
	return pending
}

// reapUnregistered closes connections that never registered within
// RegisterTimeout and returns how many were dropped (S-3). Without this a
// client that opens /ws and stays silent holds a goroutine and a file
// descriptor forever: the registry only knows about registered devices.
func (s *Server) reapUnregistered() int {
	deadline := time.Now().Add(-s.cfg.RegisterTimeout)
	s.mu.Lock()
	stale := make([]*peer, 0, len(s.peers))
	for _, p := range s.peers {
		if p.Info().Role == "" && p.connectedAt.Before(deadline) {
			stale = append(stale, p)
		}
	}
	s.mu.Unlock()
	for _, p := range stale {
		_ = p.Close("registration timeout")
	}
	return len(stale)
}
