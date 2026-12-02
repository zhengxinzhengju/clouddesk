// CloudDesk Monorepo — Architecture Notes (Batch A baseline)

## Layout

| Directory | Plane / layer | Contents |
|---|---|---|
| `proto/` | Capability extension layer | Binary message protocol: header codec, category registry (0x01xx…0x08xx), per-category version negotiation, message bodies (input / clipboard / file / screenshot / power). |
| `engine/` | Protocol engine anti-corruption layer | `Engine` / `MediaSession` / `ReliableStream` / `UnreliableStream` interfaces + `StubEngine` (in-memory, weak-net simulation). The minirtc binding will replace the stub behind the same interfaces; business code never touches engine internals (RK-08). |
| `mgmt/` | Management plane core | Instance six-state lifecycle state machine (incl. BOOT_FAILED), idempotent (`requestId`-dedup) power manager, thread-safe instance registry. |
| `session/` | Session plane (placeholder) | WSS signaling, device registration, presence, TURN credentials — later batches. |
| `agent/` | Instance agent (placeholder) | Controlled side — later batches. |
| `client/` | Desktop control client (placeholder) | Later batches. |
| `web/` | Web console (placeholder) | Later batches. |

## Tech mapping (environment decision)

The architecture document's Rust pick is mapped to Go per the toolchain
decision:

- tokio → goroutines + `sync`
- axum → `net/http` (later batches)
- identical module boundaries, interfaces and message contracts.

## Protocol summary

- Frames: 16-byte little-endian `MessageHeader` (version, category, type,
  flags, seq, payload length) followed by the body.
- Categories: `0x01xx` input · `0x02xx` clipboard · `0x03xx` file ·
  `0x04xx` screenshot · `0x05xx` session control · `0x06xx` power notify ·
  `0x07xx` peripheral (reserved) · `0x08xx` audio (reserved).
- Version negotiation: per-category `min(local, peer)`; categories the peer
  did not declare are treated as unsupported; unknown-category messages are
  dropped silently and counted (not an error); versions newer than
  supported are rejected with `ErrVersionMismatch`.

## Instance lifecycle (management plane)

OFF → BOOTING → READY → IN_USE → SHUTTING_DOWN → OFF, plus BOOT_FAILED on
boot timeout. Boot is allowed from OFF and BOOT_FAILED (retry). Power
commands are idempotent per `requestId` (replays return the first outcome)
and illegal transitions return descriptive errors.

## Session plane (session/ package, batch B)

Signaling is WSS + JSON envelope (`{"type": "...", "data": {...}}`), separate
from the binary media/capability protocol in `proto/`:

| File | Responsibility |
|---|---|
| `wsproto.go` / `ws.go` / `ws_client.go` | Minimal RFC 6455 implementation (handshake, frame codec, masked client). **Dependency note:** `gorilla/websocket` could not be fetched (module proxy returned 502, no network), so the hand-rolled implementation is the actual choice this batch. Fragmentation is not supported (FIN must be set); frame size capped at 8 MiB. Swap for gorilla/websocket later behind the `wsServerConn`/`wsClientConn` surface. |
| `signaling.go` | JSON envelope + message schemas: register/registered, heartbeat/pong, join/join_result, offer/answer/ice, turn_credentials, session_end, error. |
| `peer.go` | `Conn` interface (Seq/Info/Send/Close) + `peer` with an outbound queue drained by a write goroutine. |
| `registry.go` | Online device table (instance ID -> conn, control seq -> conn), heartbeat last-seen tracking, sweep of silent peers (default 90s timeout), offline broadcast. |
| `turn.go` | Coturn REST-API credentials: `username = "<expiryUnix>:<deviceID>"`, `credential = base64(HMAC-SHA1(secret, username))`, TTL default 600s; secret injected from config (never hard-coded). |
| `coordinator.go` | Join validation (instance online + `StateProvider` ready gate), per-instance session limit (default 4), targeted offer/answer/ice relay, session lifecycle events via injected `StateReporter` (first session -> IN_USE, last -> READY), cleanup on disconnect. |
| `server.go` / `handlers.go` | HTTP+WS server (`/ws`, `/healthz`), Start/Shutdown, heartbeat sweeper, message dispatch. |

Signaling sequence:

```
control                         session plane                        instance
  |-- register(control) -------------->|                                  |
  |<-- registered{ok,connSeq} ---------|                                  |
  |<-- turn_credentials ---------------|                                  |
  |                                    |<---------- register(instance) ---|
  |                                    |----------- registered ---------->|
  |                                    |----------- turn_credentials ---->|
  |-- join{instanceId} --------------->|                                  |
  |                                    |-- join{sessionId,controlSeq} --->|
  |<-- join_result{ok,sessionId} ------|                                  |
  |-- offer{sessionId,sdp} ----------->|-- offer ------------------------>|
  |<-- answer -------------------------|<--------- answer{sessionId} -----|
  |-- ice ---------------------------->|-- ice -------------------------->|
  |-- session_end -------------------->|-- session_end ------------------>|
```

The management plane plugs in through `StateProvider.CanAcceptSession` and
`StateReporter.SessionEstablished/SessionEnded`, so `session` never imports
`mgmt`; an adapter can map READY/IN_USE to the batch-A state machine events
`EventSessionOpen`/`EventSessionClose`.

## File transfer (transfer/ package, batch B)

| File | Responsibility |
|---|---|
| `pathsafe.go` | Destination whitelist + system-directory deny list + plain-name rule: rejects `..`, separators, absolute paths, control bytes (embedded NUL), `:` (NTFS alternate data streams such as `invoice.pdf:hidden.exe`), Windows-reserved punctuation and trailing dot, and reserved device names matched on the stem before the first dot (`NUL.tar.gz`). |
| `sender.go` | Offer -> Accept -> chunk/ack loop (CRC-32 per chunk, retransmit up to N times) -> completion marker; resumes at `Accept.ResumeOffset`. |
| `receiver.go` | Validates the offer, writes chunks by offset, persists `<dest>.meta.json` resume state after every chunk, verifies CRC-32 + SHA-256, promotes `<dest>.part` on success and rejects traversal names. |
| `manager.go` / `dispatch.go` / `tasks.go` | `Manager` owns tasks on one reliable stream: transfer-ID generation, inbound frame dispatch, concurrency limit (default 4), cancel/resume, task and statistics snapshots. |

Lifecycle: `OFFER -> (ACCEPT | reject) -> CHUNK/ACK* -> COMPLETE(verify)`;
an interrupted send resumes with `Manager.Resume(taskID)`, which reuses the
transfer ID so the receiver answers with the chunks it already holds.

## Assembly, commands and console (batch C)

### Runnable processes

| Command | Role | Configuration |
|---|---|---|
| `go run ./cmd/session-server` | Signaling server (`/ws`, TURN credentials) | `-addr`, `-heartbeat-timeout`, `-turn-ttl`, `-turn-urls`, `-max-sessions`; `CLOUDDESK_TURN_SECRET` is **required** and never hard-coded |
| `go run ./cmd/mgmt-server` | Management REST API + web console | `-addr`, `-audit-file`, `-audit-max-size` (MiB), `-audit-max-files`, `-static-dir` (default `web`), `-session-addr`, `-seed N`, `-max-store-lines`, `-max-store-cmds` (all flags with `CLOUDDESK_*` env fallbacks) |
| `go run ./cmd/demo` | End-to-end walkthrough in one process | printed timeline + audit trail; exits non-zero if fewer than 5 audit events |

### Management plane REST (`mgmt/api.go`)

`GET /api/instances` · `GET /api/instances/{id}` · `POST /api/instances/{id}/power`
(`{action:"on"|"off", requestId}` — idempotent, 409 on illegal transition,
404 on unknown instance) · `POST /api/instances/{id}/agent-ready` ·
`POST /api/instances/{id}/shutdown-complete` · `GET /api/audit?instanceID=&type=&limit=&offset=` ·
`GET /livez` · `GET /readyz` · `GET /healthz` (deprecated) · `/` static assets. Errors
are `{code, message}`. Since the hardening batch the API is token-guarded and
CORS is a loopback whitelist — see
[Security & persistence](#security--persistence-hardening-batch-r-4-r-3).

#### Probe endpoints (E-1)

| Endpoint | Semantics | Status |
|---|---|---|
| `GET /livez` | **Liveness only**: the process is up and serving. No dependency checks whatsoever — a restart can never repair a disk, so a degraded store must not become a liveness failure (restart storm). | always `200 {"status":"alive"}` |
| `GET /readyz` | **Readiness**: `200 {"status":"ok"}` while the state store is healthy; `503 {"status":"degraded","store":…}` when it is not (S-4), so an orchestrator stops routing traffic but keeps the pod alive for inspection. | `200` / `503` |
| `GET /healthz` | **Deprecated alias of `/readyz`** (kept for existing dashboards): identical status and body, plus `Deprecation: true`, `Sunset: <date>` and a `Warning` header naming the replacement. | `200` / `503` |

Kubernetes wiring: `livenessProbe → GET /livez`, `readinessProbe → GET
/readyz`. All three probes are exempt from token authentication (probes
cannot carry credentials). `/healthz` is scheduled for removal at the
advertised `Sunset` date (currently 2028-12-31).

Request contract: bodies are capped at 64 KiB (an oversized body is truncated and
therefore fails JSON decoding → `400 invalid_request`; a `413` contract is listed
as future work in Known limitations), and `requestId` is capped at **128 bytes** →
`400 {code:"invalid_request_id", message:"requestId must be 1..128 bytes"}`
(M-3). The dedup table holds up to 10000 keys and each is persisted, so an
unbounded key would let ordinary bodies inflate both memory and the state log by
hundreds of megabytes; a rejected key never enters the table, and the check also
lives in `PowerManager.applyCommand` so embedded callers cannot bypass it.

Idempotency contract (QA defect D-1/D-2 fixes): the "is this the first request
for this requestId" decision lives inside `PowerManager.applyCommand`, which
already serializes on its own mutex, and is returned per call as
`PowerResult.Replayed`. `api.handlePower` audits only `Replayed == false`, so a
single requestId yields exactly one `power.on`/`power.off` record even when
identical requests race. A replay of a *rejected* requestId keeps the first
outcome's 409 status (body: `accepted:false, idempotentReplay:true`) instead of
turning into 200.

### Audit (`mgmt/audit.go`)

Ring buffer (default 2000) plus optional JSONL file. Event types:
`session.connect`, `session.disconnect`, `power.on`, `power.off`,
`session.kick`. Fields: timestamp ms, type, instance ID, actor, IP, detail.
Queries are newest-first with limit/offset pagination — they read the
in-memory ring only and are therefore unaffected by file rotation.

**File rotation (E-2):** the JSONL mirror is size-rotated instead of growing
forever. Defaults: 10 MiB per file (`DefaultAuditMaxSizeBytes`), 5 generations
(`<file>.1` … `<file>.5`, oldest deleted). Crossing the threshold closes the
active file, shifts the chain and installs a fresh active file through
`<file>.tmp` + rename, so readers only ever observe a complete file. The
rotation runs on a lock separate from the ring, so queries never block on
disk work. Operator knobs (flag, env fallback): `-audit-max-size` (MiB) /
`CLOUDDESK_AUDIT_MAX_SIZE`, `-audit-max-files` / `CLOUDDESK_AUDIT_MAX_FILES`;
invalid values WARN and fall back to the defaults. An existing oversized file
picked up on restart rotates on its first record.

### Plane wiring (`session/mgmtadapter.go` + `mgmt/bridge.go`)

`session.MgmtAdapter` implements `StateProvider` + `StateReporter` on top of two
small interfaces (`InstanceStateGetter`, `SessionStateReporter`);
`mgmt.SessionBridge` supplies them (state-machine transition + audit record).
Package `session` still imports nothing from `mgmt`; `cmd/demo` wires both.

### Web console (`web/`)

Vanilla HTML/CSS/JS, no build step: instance cards with state badges and
idempotent power buttons (a click keeps its `requestId` until the request
returns), a signaling connect panel (WS log + placeholder video area), a local
file panel (SHA-256 computed in the browser; HTTP upload lands later) and the
audit timeline. Served by `mgmt-server` at `/` via `-static-dir web`.

### Native skeletons (`native/`)

`native/client-desktop/` (CMake + `engine_bridge.h/.cpp` + `main.cpp`) and
`native/agent/` (service entry, `screen_capture.h`, `input_inject.h`, systemd
unit) mirror the Go `engine`/`proto` contracts. **No C++ toolchain exists on
this machine, so nothing under `native/` was compiled**; the READMEs state the
build prerequisites (C++17, CMake ≥ 3.20, minirtc via `-DMINIRTC_ROOT`, LGPL
linking form per legal gate G0).

## Security & persistence (hardening batch: R-4, R-3)

### Authentication model (R-4)

Both planes refuse anonymous traffic once a token is configured. Tokens are
injected from flags or the environment and are never hard-coded, never logged
and never echoed in a response.

| Plane | Config | Accepted forms | Exempt |
|---|---|---|---|
| Management REST (`mgmt/auth.go`) | `AuthConfig{APIToken, AdminToken, Disabled}` ← `-api-token` / `-admin-token` / `-auth-disabled`, `CLOUDDESK_API_TOKEN` / `CLOUDDESK_ADMIN_TOKEN` (flag beats env) | `Authorization: Bearer <token>`, `X-API-Key: <token>` | `GET /livez`, `GET /readyz`, `GET /healthz` (deprecated), every non-`/api` path (the static console), `OPTIONS` preflights |
| Signaling WS (`session/handlers.go`) | `Config.AuthToken` ← `-auth-token` / `CLOUDDESK_SESSION_TOKEN` | `register.data.token` | nothing (the token is checked before any other register field) |

Behaviour matrix (`mgmt.NewAPIWithConfig`, S-1 semantics — four postures ×
four endpoint classes):

| Posture | Credential sent | `GET /api/instances` | `POST …/power` | `GET /api/audit` | `GET /healthz` |
|---|---|---|---|---|---|
| **dev** (no token) | none / anything | 200 | 200 | 200 | 200 |
| **API only** (`APIToken` set, `AdminToken` empty) | none | 401 + `WWW-Authenticate` | 401 | 401 | 200 |
| | `APIToken` | 200 | 200 | 200 (audit degrades to APIToken) | 200 |
| | any other secret | 401 | 401 | 401 | 200 |
| **audit only** (`AdminToken` set, `APIToken` empty) | none | 401 | 401 | 401 | 200 |
| | `AdminToken` | **401** (never a management token) | **401** | 200 | 200 |
| **dual token** | none | 401 | 401 | 401 | 200 |
| | `APIToken` | 200 | 200 | **401** (admin required) | 200 |
| | `AdminToken` | **401** | **401** | 200 | 200 |
| any posture with `-auth-disabled` | anything | 200 | 200 | 200 | 200 |

The `GET /healthz` column is the deprecated alias of `/readyz` (E-1); its
status codes are identical to readiness. This table is double-locked: the
executable copy lives in `mgmt/regression_doc_test.go`
(`TestRegression_N1_AuthMatrixMatchesDocumentation`), and
`mgmt/docsync_test.go` parses this very markdown table back and compares it
cell by cell — editing the doc without the code (or vice versa) turns CI red
with the exact disagreeing cell.

Invariant: **`AdminToken` is an audit credential only — it never authorises the
instance or power routes**, and a wrong/missing credential is always
`401 {code:"unauthorized"}` with a `Bearer` challenge, never a redirect or an
HTML error page.

Details:

- Comparisons use `crypto/subtle.ConstantTimeCompare`; the 401 body is
  `{code:"unauthorized", message:"..."}` and never contains the expected value.
- `AdminToken` empty degrades `/api/audit` to `APIToken` privileges, and the
  server prints `WARN: 未配置 AdminToken` at startup.
- `AdminToken` set with `APIToken` empty is the **audit-only** posture: the audit
  trail is protected and every other `/api` route answers 401, because the
  instance API has no credential of its own and must not fall back to the admin
  secret. Startup prints `WARN: 仅配置了 AdminToken…`.
- `APIToken` **and** `AdminToken` empty is "dev mode": everything is open and the
  server prints `WARN: 鉴权未启用…仅限开发环境`.
- A signaling `register` with a bad or missing token receives one
  `error{code:"unauthorized"}` frame and the connection is closed
  (`peer.Reject` writes the frame before the close frame so the client always
  reads the reason). A rejected peer never enters the device registry and never
  gets TURN credentials.

### CORS policy (R-4)

`mgmt/cors.go`: `CORSConfig{Origins []string, AllowAll bool}`.

- Default whitelist: `http://localhost`, `http://127.0.0.1`. Matching is exact
  on scheme+host plus a **numeric port suffix** rule, so `http://localhost:5173`
  matches `http://localhost` while `http://localhost.evil.example` and
  `http://localhost:5173.evil.example` do not.
- A whitelisted origin is echoed back **exactly** (never `*`) with
  `Vary: Origin`, `Access-Control-Allow-Methods: GET, POST, OPTIONS`,
  `Access-Control-Allow-Headers: Content-Type, X-Actor, Authorization, X-API-Key`
  and `Access-Control-Max-Age: 600`.
- A non-whitelisted origin gets **no** CORS header at all.
- `OPTIONS` is answered by the CORS layer with `204` (before authentication,
  since preflights cannot carry credentials).
- `-cors-allow-all` (`CLOUDDESK_CORS_ALLOW_ALL`) restores `*` and is dev-only;
  the server prints `WARN: CORS 全通配已启用`.
- CORS wraps authentication in `API.Handler()`, so a `401` body is still
  readable by a whitelisted browser origin.

### Persistence format (R-3)

`mgmt/persist.go` (`JSONLStore`) + `mgmt/records.go`. One JSON object per line,
append-only:

```
{"ts":1735689600123,"kind":"instance","data":{"id":"...","name":"desk-01","state":"READY","failureReason":"","createdAtMs":...,"stateChangedAtMs":...}}
{"ts":1735689600456,"kind":"command","data":{"requestId":"req-1","instanceId":"...","action":"POWER_ON","accepted":true,"reason":"","atMs":...}}
```

- Written on every instance state change (`InstanceRegistry.SetStore` attaches a
  state listener) and on every accepted **or rejected** power command
  (`PowerManager.applyCommand`).
- Replay keeps the newest `instance` record per ID and every `command` record.
- Fault tolerance: a line that fails to decode is skipped, counted and logged
  (max 5 details + one summary); loading never aborts. On open, a log whose last
  byte is not `\n` (process killed mid-write) gets a repair newline so the next
  append cannot be glued onto the truncated line.
- Compaction: more than `DefaultMaxStoreLines` (4096) lines rewrites the log as
  the newest record per instance plus all commands, through `<path>.tmp` +
  `rename` (append handle closed first, because Windows cannot replace an open
  file).
- Concurrency: a single write mutex serializes appends, the replay cache and
  compaction.

### Restart state recovery

`mgmt/recover.go` (`Recover`) replays the store into the registry, then into the
power manager. Instances are restored first so a replayed command can always
resolve its instance.

| Persisted state | Adopted after restart | Why |
|---|---|---|
| `OFF`, `READY`, `BOOT_FAILED` | unchanged (failure reason kept) | stable, externally observable states |
| `IN_USE` | `READY` | the session died with the process, the desktop did not |
| `BOOTING` | `BOOT_FAILED` + `recovered: boot was interrupted by a process restart` | nobody will ever complete that boot |
| `SHUTTING_DOWN` | `OFF` | finish the shutdown the operator asked for instead of leaving it pending |
| unknown value | `OFF` (+ warning log) | fail safe |

**Idempotency across restarts** — the core of R-3: `CommandRecord`s rebuild the
`requestId` → first-outcome table, so a console that retries a `power` POST
after a restart receives the original answer with `idempotentReplay: true`, the
instance is not driven through a second transition, and no second
`power.on`/`power.off` audit record is written. Dedup entries are held in a FIFO
table capped at `DefaultDedupCapacity` (10000); eviction forgets only the
answer, never the state: a replayed evicted requestId is re-evaluated against
the current state and is normally rejected as an illegal transition
(`PowerManager.Evicted` exposes the count).

`cmd/mgmt-server` wiring: `-data-dir` (default `./data`, env
`CLOUDDESK_DATA_DIR`) holds `state.jsonl`; the file is replayed before the
listener opens, demo instances are seeded only when the store is empty, and the
handle is synced (`Close`) on shutdown. Startup logs the replay summary
(instances / commands / interrupted / corrupted lines).

**Store capacity flags (E-3):** the compaction bounds are operator-tunable
since batch E — `-max-store-lines` (default 4096) and `-max-store-cmds`
(default 10000), with env fallbacks `CLOUDDESK_MAX_STORE_LINES` /
`CLOUDDESK_MAX_STORE_CMDS`. Non-positive or unparsable values WARN and fall
back to the defaults; the effective pair is logged at startup. The flags feed
`OpenJSONLStoreWithLimits`, and a process-level regression test
(`cmd/mgmt-server/main_test.go`,
`TestMgmtServer_StoreLimitFlagsReachTheStore`) drives the real binary with
tiny limits to prove the wiring compacts.

## Hardening batch D2 (technical debt D-7…D-14)

| Item | Where | Behaviour now |
|---|---|---|
| D-14 cross-platform `:` | `transfer/pathsafe.go` (`validateNameChars`) | `:` is refused only on Windows, with an explicit NTFS alternate-data-stream message; POSIX accepts `report:2024.txt`. Control bytes stay refused everywhere. |
| D-8 handshake key | `session/ws.go` (`wsValidateKey`) | `Sec-WebSocket-Key` must be base64 of exactly 16 bytes; otherwise 400 and the connection is never upgraded. The response never echoes the key. |
| D-9 zero-byte files | `transfer/receiver.go`, `transfer/dispatch.go` | An offer with `FileSize == 0` is accepted: no `FileChunk`, sender goes straight to `FileComplete`, receiver promotes a 0-byte file after verifying `e3b0c442…b855` (SHA-256 of the empty string). The receive task is finished by the completion marker, not by a chunk. |
| D-10 API method semantics | `mgmt/api_routes.go` | Route table is the single source of truth. `/api/…` with a known path and wrong verb → `405` + `Allow`; unknown path (or trailing slash) → `404`; both answer `{code,message}` JSON. Non-API misses still fall through to the static handler. |
| D-11 shutdown drain | `session/handlers.go`, `session/server.go` | Every per-connection write goroutine is in the server `WaitGroup`; `Shutdown` waits for them with the caller's context as timeout. |
| D-12 session participants | `session/coordinator.go` (`EndSession`) | Only the control or the instance of a session may end it; a third connection gets `relay_failed` and the session survives. `nil` initiator (server cleanup) stays allowed; ending an unknown session is still a no-op. |
| D-13 dial retry | `session/client.go` | `Dial` retries transient handshake failures: 3 attempts, 50 ms backoff doubling, 500 ms budget. `WithDialAttempts(0)` restores the single-attempt behaviour; `WithDialBackoff` / `WithDialBudget` override the policy. |
| D-7 sweeper lifecycle | `session/server.go` (`Handler`) | Serving `Handler()` starts the heartbeat sweeper once (`sync.Once`), so embedded/`httptest` deployments sweep silent peers without calling `Start()`. `Start()` uses the same once; `Shutdown` stops it through the existing stop channel. |

`mgmt` has no heartbeat to sweep (the session plane owns presence), so D-7's
sweeper lives in `session`; `mgmt.API` gained no lifecycle API.

### Zero-byte file contract (D-9)

- `FileOffer.FileSize == 0` is legal; `ChunkSize` must still be > 0.
- Zero `FileChunk` frames; exactly one `FileComplete` marker.
- Receiver creates `<dest>.part`, verifies the empty digest, renames to `<dest>`
  (a 0-byte regular file) and removes the resume metadata.
- A wrong declared digest fails verification exactly like any other size.

### CI (`.github/workflows/ci.yml`)

| Job | Runner | Command |
|---|---|---|
| `linux-race` | ubuntu-latest | `go build ./... && go vet ./... && go test -race ./... -count=1 -timeout 10m` (CGO enabled for this job only) |
| `cross-test` | matrix: ubuntu / windows / macos | `go build ./... && go vet ./... && go test ./... -count=1` |

Both jobs: Go 1.26 (matching `go.mod`), module cache keyed on `go.mod`, 15
minute timeout. macOS is `continue-on-error` (informational): the team has no
macOS machine, the tree is stdlib-only and Linux/Windows are authoritative.

**Verification note:** the development machine has no cgo toolchain, so
`go test -race` was never executed locally. The race job is correctness-by-config
until the first CI run; that run must be inspected manually (green `linux-race`
and no `WARNING: DATA RACE` in the log).

**Platform-branch note:** several cases are intentionally platform-split (D-14
`:` policy, NTFS reserved names, alternate data streams). The POSIX arm of those
matrices only logs (`t.Logf`) or is skipped on Windows, so it is **verified by the
`cross-test` CI job on ubuntu/macos, not on the development machine**.

## Known limitations (open)

Items fixed in the hardening batches are deliberately absent from this list.

1. **`native/` is uncompiled.** `native/client-desktop` and `native/agent` mirror
   the Go `engine`/`proto` contracts but no C++17 toolchain or minirtc SDK exists
   on the build machine; the READMEs state the prerequisites (CMake ≥ 3.20,
   `-DMINIRTC_ROOT`, LGPL linking per gate G0).
2. **Media engine is a stub.** `engine.StubEngine` satisfies the interfaces with
   an in-memory stream; the web console's video area stays a placeholder until
   the minirtc binding lands.
3. **No HTTP upload endpoint for the console.** `web/app.js` hashes files
   locally and lists them; the browser → agent upload path arrives with the
   transfer-plane integration.
4. **Audit storage is memory-first.** A ring buffer (2000) plus a rotated
   JSONL mirror (E-2: 10 MiB × 5 generations, CLI-tunable); there is no
   query engine beyond limit/offset and no archival/compression — a real
   deployment still ships the JSONL chain to a log store.
5. **Signaling transport is hand-rolled.** `session/ws*` implements RFC 6455
   without fragmentation and without extensions (`permessage-deflate`); 8 MiB
   frame cap. `gorilla/websocket` could not be fetched when the batch was built.
6. **Single-node management plane.** Instances, the dedup table and the store are
   per-process; there is no leader election or shared dedup across replicas.
7. **`-cors-allow-all` and dev mode exist by design.** Both print a startup WARN;
   neither is meant for production.
8. **Oversized bodies answer `400`, not `413` (M-2, deferred by decision).** The
   64 KiB cap is enforced by truncation, so the request fails JSON decoding and
   returns `400 invalid_request`. Moving to `http.MaxBytesReader` with
   `413 {code:"payload_too_large"}` is a client-visible contract change that also
   needs the e2e/keep-alive tests updated (MaxBytesReader sets
   `Connection: close`); it is parked deliberately, not forgotten.

## Round-2 review fixes (S-1…S-4)

| Item | Where | Behaviour now |
|---|---|---|
| **S-1** admin-token-only posture | `mgmt/auth.go` (`Enabled`, `APIGuarded`, `AuditOnly`), `cmd/mgmt-server` startup log | Authentication is on when **either** token is set. With only `AdminToken`, `/api/audit` requires it and **every other `/api` route answers 401** — an admin secret never doubles as a management token, and the instance API is never silently open. Startup logs one of four postures: open (dev) / audit-only / API-token-as-admin / dual token. |
| **S-2** compaction trims commands | `mgmt/compact.go` (`compactLocked`, `trimCommands`), `mgmt/persist.go` | A snapshot keeps the newest record per instance plus at most `DefaultMaxStoreCmds` (10000, aligned with `DefaultDedupCapacity`, configurable via `OpenJSONLStoreWithLimits`) command outcomes; the in-memory replay cache is trimmed on every append too. After a rewrite the next trigger becomes `compacted size + maxLines`, so a snapshot larger than `maxLines` cannot be rewritten on every append (write amplification stays amortised). The three bounds on purpose do not coincide: **memory ≤ `maxCmds` (10000)**, **on-disk snapshot = `maxCmds + maxLines`** (default 14096 lines) and a snapshot floor of `maxCmds` entries; rewriting costs one full snapshot per `maxLines` appends (≈ a few lines of write per append). Invariants to assert: `Lines() <= CompactAt()` and "one append adds exactly one line". `Lines()`/`CompactAt()`/`CommandCount()` expose them. |
| **S-3** unregistered connections | `session/server.go` (`RegisterTimeout`, `MaxPendingConns`, `reapUnregistered`, `pendingCount`), `session/handlers.go` | An upgraded connection that never registers is closed by the sweeper after `RegisterTimeout` (default 10 s), and at most `MaxPendingConns` (default 128) may exist at once — beyond that the upgrade is refused with `503` *before* hijacking, so the client sees a real status. |
| **S-4** degraded store | `mgmt/persist.go` (`Health`, `degradeLocked`), `mgmt/power.go` (`Degraded`), `mgmt/api.go` | A failed rewrite/append/reopen marks the store degraded (first reason kept). `GET /healthz` then answers `503 {"status":"degraded","store":"…"}` and every mutating route answers `503 {code:"persistence_unavailable"}` instead of claiming success: a command that cannot be recorded could be replayed differently after a restart (R-3). Reads keep working so an operator can inspect the plane. |

D-10 fallback consistency (same round): `"/api"` no longer redirects to `"/api/"`, and
escaped spellings such as `"/api%2Finstances"` (which `ServeMux` resolves before
matching and would otherwise answer with its plain-text 404) now return the JSON
`{code:"not_found"}` body. `Vary: Origin` is emitted unconditionally so shared
caches cannot replay a granted CORS variant to a different origin.

Deployment note: a degraded store requires an operator restart (or a fixed
disk/permissions) to clear; the process intentionally keeps serving reads rather
than exiting, so the audit trail and instance list stay observable.

## Ops readiness (batch E: E-1…E-5)

| Item | Where | Behaviour now |
|---|---|---|
| **E-1** probe split | `mgmt/api_probes.go` (`/livez`, `/readyz`, deprecated `/healthz` alias), `mgmt/auth.go` (exemptions) | Liveness (`/livez`) is always 200 and checks nothing; readiness (`/readyz`) reports the S-4 degraded-store 503. `/healthz` keeps its historical 200/503 contract byte-for-byte plus `Deprecation: true` / `Sunset` / `Warning` headers. K8s: `livenessProbe → /livez`, `readinessProbe → /readyz`. |
| **E-2** audit rotation | `mgmt/audit.go` (`NewAuditLogWithRotation`, `rotateLocked`), `cmd/mgmt-server` (`-audit-max-size`, `-audit-max-files`) | The JSONL mirror rotates at a size threshold (default 10 MiB) keeping a generation chain (default 5, oldest deleted) via tmp+rename; the ring and queries are untouched by rotation (separate lock). |
| **E-3** store capacity CLI | `cmd/mgmt-server` (`-max-store-lines`, `-max-store-cmds` + `CLOUDDESK_MAX_STORE_*`), `resolveStoreLimits` | `OpenJSONLStoreWithLimits` is finally reachable from the CLI; invalid values WARN and fall back; effective values logged at startup; verified by a real-process e2e that forces compaction. |
| **E-4** assembly tests + X-API-Key matrix | `cmd/mgmt-server/main_test.go` (`resolveAuthConfig` seam), `mgmt/regression_doc_test.go` | The flag/env → `AuthConfig` assembly is extracted from `main` into `resolveAuthConfig` (zero behaviour change) and pinned: flag beats env, empty flag falls back, `-auth-disabled` overrides everything, admin-only = AuditOnly, dual tokens. The auth matrix gains X-API-Key rows (incl. "admin key never unlocks instances"). |
| **E-5** doc↔code lock | `mgmt/docsync_test.go` (`TestDocSync_AuthMatrixMatchesArchitectureDoc`) | The behaviour-matrix markdown table is really read from `docs/ARCHITECTURE.md` and compared cell by cell against the executable matrix. Doc edits without code (or the reverse) fail CI naming the exact posture/credential/endpoint cell. |
