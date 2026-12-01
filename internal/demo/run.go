// Package demo runs the end-to-end CloudDesk walkthrough in one process:
// management plane + signaling server + management-plane bridge + instance
// agent stand-in + control client + media/data channel (engine stub) + a real
// file transfer over the reliable stream.
//
// It exists so the whole MVP chain can be observed with a single command
// (cmd/demo) and asserted from tests without any external dependency.
package demo

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/clouddesk/clouddesk/mgmt"
	"github.com/clouddesk/clouddesk/session"
)


// Demo defaults.
const (
	defaultInstanceID = "inst-demo-001"
	defaultSecondID   = "inst-demo-002"
	defaultFileSize   = 256 * 1024
	demoChunkSize     = 32 * 1024
	transferTimeout   = 60 * time.Second
)

// Event is one line of the demo timeline.
type Event struct {
	At     time.Time
	Kind   string
	Detail string
}

// Options configures Run; the zero value is usable.
type Options struct {
	InstanceID       string // default inst-demo-001
	SecondInstanceID string // default inst-demo-002
	FileSize         int    // default 256 KiB
}

// Result is the outcome of a demo run.
type Result struct {
	Events     []Event
	Audit      []mgmt.AuditEvent
	InstanceID string
	SessionID  string
	FileSize   int
	FileSHA256 string
	Duration   time.Duration
}

// Run executes the scenario and returns the collected timeline.
func Run(ctx context.Context, opts Options) (*Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.InstanceID == "" {
		opts.InstanceID = defaultInstanceID
	}
	if opts.SecondInstanceID == "" {
		opts.SecondInstanceID = defaultSecondID
	}
	if opts.FileSize <= 0 {
		opts.FileSize = defaultFileSize
	}
	begin := time.Now()
	result := &Result{InstanceID: opts.InstanceID}
	record := func(kind, format string, args ...any) {
		result.Events = append(result.Events, Event{At: time.Now(), Kind: kind, Detail: fmt.Sprintf(format, args...)})
	}

	// ---- management plane -------------------------------------------------
	registry := mgmt.NewInstanceRegistry()
	power := mgmt.NewPowerManager(registry)
	audit, err := mgmt.NewAuditLog(mgmt.DefaultAuditCapacity, "")
	if err != nil {
		return nil, fmt.Errorf("demo: audit log: %w", err)
	}
	defer func() { _ = audit.Close() }()

	for _, spec := range []struct{ id, name string }{
		{opts.InstanceID, "desk-demo-01"},
		{opts.SecondInstanceID, "desk-demo-02"},
	} {
		if _, err := registry.RegisterWithID(spec.id, spec.name); err != nil {
			return nil, fmt.Errorf("demo: register %s: %w", spec.id, err)
		}
	}

	api, err := mgmt.NewAPI(registry, power, audit, "")
	if err != nil {
		return nil, fmt.Errorf("demo: management API: %w", err)
	}
	mgmtListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("demo: listen management API: %w", err)
	}
	mgmtHTTP := &http.Server{Handler: api.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = mgmtHTTP.Serve(mgmtListener) }()
	defer func() { _ = mgmtHTTP.Close() }()
	mgmtBase := "http://" + mgmtListener.Addr().String()
	record("mgmt.start", "REST API %s (2 instances registered: %s, %s)", mgmtBase, opts.InstanceID, opts.SecondInstanceID)

	// ---- session plane ----------------------------------------------------
	bridge, err := mgmt.NewSessionBridge(registry, audit)
	if err != nil {
		return nil, fmt.Errorf("demo: session bridge: %w", err)
	}
	adapter, err := session.NewMgmtAdapter(bridge, bridge)
	if err != nil {
		return nil, fmt.Errorf("demo: mgmt adapter: %w", err)
	}
	turnSecret, err := randomSecret()
	if err != nil {
		return nil, err
	}
	sessionServer, err := session.NewServer(session.Config{
		Addr:                   "127.0.0.1:0",
		HeartbeatTimeout:       30 * time.Second,
		TURNSSecret:            turnSecret,
		TURNTTL:                10 * time.Minute,
		TURNURLs:               []string{"turn:127.0.0.1:3478"},
		MaxSessionsPerInstance: 4,
		StateProvider:          adapter,
		StateReporter:          adapter,
	})
	if err != nil {
		return nil, fmt.Errorf("demo: signaling server: %w", err)
	}
	if err := sessionServer.Start(); err != nil {
		return nil, fmt.Errorf("demo: start signaling server: %w", err)
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = sessionServer.Shutdown(shutdownCtx)
	}()
	record("session.start", "signaling ws://%s/ws (heartbeat 30s, TURN ttl 10m, ephemeral secret)", sessionServer.Addr())

	// ---- instance agent registration -------------------------------------
	instanceClient, err := session.Dial(sessionServer.Addr())
	if err != nil {
		return nil, fmt.Errorf("demo: instance dial: %w", err)
	}
	defer func() { _ = instanceClient.Close() }()
	if err := instanceClient.Send(session.MsgRegister, session.RegisterRequest{
		Role: session.RoleInstance, InstanceID: opts.InstanceID, DeviceName: "agent-demo",
	}); err != nil {
		return nil, fmt.Errorf("demo: instance register: %w", err)
	}
	var registered session.RegisterResult
	if err := instanceClient.ReceiveType(session.MsgRegistered, &registered); err != nil {
		return nil, err
	}
	var creds session.TURNCredentials
	if err := instanceClient.ReceiveType(session.MsgTURNCredentials, &creds); err != nil {
		return nil, err
	}
	record("instance.register", "%s connSeq=%d TURN user=%s ttl=%ds", opts.InstanceID, registered.ConnSeq, creds.Username, creds.TTLSeconds)

	// ---- control client registration -------------------------------------
	controlClient, err := session.Dial(sessionServer.Addr())
	if err != nil {
		return nil, fmt.Errorf("demo: control dial: %w", err)
	}
	defer func() { _ = controlClient.Close() }()
	if err := controlClient.Send(session.MsgRegister, session.RegisterRequest{
		Role: session.RoleControl, DeviceName: "desk-control",
	}); err != nil {
		return nil, fmt.Errorf("demo: control register: %w", err)
	}
	var controlReg session.RegisterResult
	if err := controlClient.ReceiveType(session.MsgRegistered, &controlReg); err != nil {
		return nil, err
	}
	if err := controlClient.ReceiveType(session.MsgTURNCredentials, nil); err != nil {
		return nil, err
	}
	record("control.register", "desk-control connSeq=%d", controlReg.ConnSeq)

	// ---- power on (idempotent, replayed once) ----------------------------
	boot, err := postPower(ctx, mgmtBase, opts.InstanceID, "on", "req-boot-1")
	if err != nil {
		return nil, err
	}
	replay, err := postPower(ctx, mgmtBase, opts.InstanceID, "on", "req-boot-1")
	if err != nil {
		return nil, err
	}
	record("power.on", "requestId=req-boot-1 accepted=%v state=%s; replay idempotent=%v state still %s",
		boot.Accepted, boot.State, replay.IdempotentReplay, replay.State)

	ready, err := postAction(ctx, mgmtBase, opts.InstanceID, "agent-ready")
	if err != nil {
		return nil, err
	}
	record("agent.ready", "state=%s", ready.State)

	// ---- join -------------------------------------------------------------
	if err := controlClient.Send(session.MsgJoin, session.JoinRequest{InstanceID: opts.InstanceID, RequestID: "join-1"}); err != nil {
		return nil, fmt.Errorf("demo: join: %w", err)
	}
	var joined session.JoinResult
	if err := controlClient.ReceiveType(session.MsgJoinResult, &joined); err != nil {
		return nil, err
	}
	if joined.Result != session.ResultOK {
		return nil, fmt.Errorf("demo: join rejected: %s", joined.Message)
	}
	var notice session.InstanceJoinNotice
	if err := instanceClient.ReceiveType(session.MsgJoin, &notice); err != nil {
		return nil, err
	}
	result.SessionID = joined.SessionID
	record("session.join", "sessionID=%s controlSeq=%d (instance notified)", joined.SessionID, notice.ControlSeq)

	// ---- media + data channel (engine anti-corruption layer, stub) -------
	eng, mediaLog, err := runMediaDemo(opts.InstanceID)
	if err != nil {
		return nil, err
	}
	for _, line := range mediaLog {
		record(line.kind, "%s", line.detail)
	}
	_ = eng

	// ---- file transfer over the reliable stream --------------------------
	workDir, err := os.MkdirTemp("", "clouddesk-demo-")
	if err != nil {
		return nil, fmt.Errorf("demo: temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(workDir) }()
	recvDir := filepath.Join(workDir, "received")
	if err := os.MkdirAll(recvDir, 0o755); err != nil {
		return nil, fmt.Errorf("demo: receive dir: %w", err)
	}
	srcPath := filepath.Join(workDir, "report.pdf")
	srcDigest, err := writeDemoFile(srcPath, opts.FileSize)
	if err != nil {
		return nil, err
	}
	transferLog, err := runTransferDemo(ctx, eng, opts.InstanceID, srcPath, srcDigest, recvDir, workDir)
	if err != nil {
		return nil, err
	}
	for _, line := range transferLog {
		record(line.kind, "%s", line.detail)
	}
	result.FileSize = opts.FileSize
	result.FileSHA256 = srcDigest

	// ---- session end + shutdown ------------------------------------------
	if err := controlClient.Send(session.MsgSessionEnd, session.SessionEnd{SessionID: joined.SessionID, Reason: "demo finished"}); err != nil {
		return nil, fmt.Errorf("demo: session end: %w", err)
	}
	var endNotice session.SessionEnd
	if err := instanceClient.ReceiveType(session.MsgSessionEnd, &endNotice); err != nil {
		return nil, err
	}
	record("session.end", "reason=%q (instance released, audited as session.disconnect)", endNotice.Reason)

	off, err := postPower(ctx, mgmtBase, opts.InstanceID, "off", "req-off-1")
	if err != nil {
		return nil, err
	}
	record("power.off", "requestId=req-off-1 state=%s", off.State)
	confirmed, err := postAction(ctx, mgmtBase, opts.InstanceID, "shutdown-complete")
	if err != nil {
		return nil, err
	}
	record("power.off.confirmed", "state=%s", confirmed.State)

	// ---- second instance: boot failure path ------------------------------
	secondClient, err := session.Dial(sessionServer.Addr())
	if err != nil {
		return nil, fmt.Errorf("demo: second instance dial: %w", err)
	}
	defer func() { _ = secondClient.Close() }()
	if err := secondClient.Send(session.MsgRegister, session.RegisterRequest{
		Role: session.RoleInstance, InstanceID: opts.SecondInstanceID, DeviceName: "agent-demo-2",
	}); err != nil {
		return nil, fmt.Errorf("demo: second instance register: %w", err)
	}
	if err := secondClient.ReceiveType(session.MsgRegistered, nil); err != nil {
		return nil, err
	}
	if err := secondClient.ReceiveType(session.MsgTURNCredentials, nil); err != nil {
		return nil, err
	}
	secondBoot, err := postPower(ctx, mgmtBase, opts.SecondInstanceID, "on", "req-boot-2")
	if err != nil {
		return nil, err
	}
	if err := power.ReportBootTimeout(opts.SecondInstanceID, "agent heartbeat missing after 60s"); err != nil {
		return nil, fmt.Errorf("demo: boot timeout: %w", err)
	}
	if instance, err := registry.Get(opts.SecondInstanceID); err == nil {
		state, _ := instance.State()
		record("boot.failed", "%s state=%s (was %s) reason=%q", opts.SecondInstanceID, state, secondBoot.State, instance.FailureReason())
	}

	// ---- audit summary ----------------------------------------------------
	query := audit.Query(mgmt.AuditFilter{Limit: 50})
	result.Audit = query.Events
	kinds := map[mgmt.AuditEventType]int{}
	for _, event := range query.Events {
		kinds[event.Type]++
	}
	record("audit.summary", "%d events: power.on=%d power.off=%d session.connect=%d session.disconnect=%d",
		query.Total, kinds[mgmt.AuditPowerOn], kinds[mgmt.AuditPowerOff], kinds[mgmt.AuditSessionConnect], kinds[mgmt.AuditSessionDisconnect])
	result.Duration = time.Since(begin)
	return result, nil
}

