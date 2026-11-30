package main

// agent.go — the core manager and the HTTPS API.
//
// The agent contains NO inbound logic (node-plan.md, Decision 2): the panel
// renders the node's complete Xray config and pushes it; this file only
// writes that config, (re)starts the core, forwards user deltas and traffic
// queries to the core's own API through the repo's xray package, and reports
// status. Render drift between panel and node is impossible because there
// is only one renderer — the panel's.

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/xray"
)

// AgentVersion is reported by GET /node/v1/status so the panel's node list
// can show which agent build a node runs.
//
// 1.2.0 (fix section 3) is the capability line for the auxiliary engines:
// an agent at 1.2.0 or newer supervises the sing-box / mita / TrustTunnel
// engines beside the Xray core and answers the engines + auxlimits
// endpoints; the panel refuses auxiliary inbound targets on anything
// older (or on an agent whose bin/ lacks the engine binaries — see the
// Engines field of the status reply).
const AgentVersion = "1.2.0"

// coreRunner is the seam between the agent and the Xray core process. It
// exists so the apply logic (idempotence above all) is testable with a fake:
// a test must be able to prove "same config twice = one core start" without
// a real Xray binary on the box. The real implementation wraps xray.Process.
type coreRunner interface {
	Start(cfg *xray.Config) error
	Stop() error
	IsRunning() bool
	APIPort() int
}

// processRunner is the production coreRunner, driving the core through the
// same xray.NewProcess / Process surface the panel itself uses — the node
// and the panel therefore supervise their cores identically.
type processRunner struct {
	proc *xray.Process
}

func (r *processRunner) Start(cfg *xray.Config) error {
	p := xray.NewProcess(cfg)
	if err := p.Start(); err != nil {
		return err
	}
	r.proc = p
	return nil
}

func (r *processRunner) Stop() error {
	if r.proc == nil {
		return nil
	}
	return r.proc.Stop()
}

func (r *processRunner) IsRunning() bool {
	return r.proc != nil && r.proc.IsRunning()
}

// APIPort returns the running core's gRPC API port, 0 when the core is down.
// xray.Process.GetAPIPort is nil-safe by design (see process.go); the
// r.proc == nil check here covers "never started".
func (r *processRunner) APIPort() int {
	if r.proc == nil {
		return 0
	}
	return r.proc.GetAPIPort()
}

// coreManager owns the core process and the applied-config hash.
//
// ALL core operations — apply, user deltas, traffic — are serialised
// through the one mutex: HTTP handlers run concurrently, and the core's API
// port belongs to whichever Process is current, so an apply restarting the
// core while a user op dials the old port (or a traffic read races a
// restart) would produce exactly the flaky, hard-to-reproduce failures this
// lock exists to prevent. The operations are short and infrequent; the
// serialisation costs nothing real.
type coreManager struct {
	mu     sync.Mutex
	runner coreRunner
	// configPath is where the applied config is persisted (xray.GetConfigPath()
	// at construction time — prepareHome has already pointed VPNUI_BIN_FOLDER
	// at the agent's bin dir by then). Held as a field so tests can use a
	// temp path without env juggling.
	configPath string
	// hash is the lowercase hex SHA-256 of the config bytes last written to
	// configPath — the "current applied config" the status endpoint reports.
	hash string
}

func newCoreManager(runner coreRunner, configPath, initialHash string) *coreManager {
	return &coreManager{runner: runner, configPath: configPath, hash: initialHash}
}

// Hash returns the applied config hash ("" when nothing was ever applied).
func (m *coreManager) Hash() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.hash
}

func (m *coreManager) IsRunning() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.runner.IsRunning()
}

func (m *coreManager) APIPort() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.runner.APIPort()
}

// applyResult reports what one Apply call did.
type applyResult struct {
	Applied bool
	Hash    string
}

// Apply makes raw the node's running config, restarting the core ONLY when
// the config actually changed.
//
// The hash comparison comes first and is the whole point: the panel pushes
// the full config on every inbound edit, and a core restart drops every live
// connection on the node. If the pushed bytes hash to the value already
// applied AND the core is up, the correct action is to touch nothing and
// say so ({applied:false}). The "and the core is up" half matters too: if a
// previous start failed, the hash on disk already equals the pushed hash,
// but the node is serving nothing — a retry must fall through and start the
// core rather than proudly reporting a no-op.
func (m *coreManager) Apply(raw []byte) (applyResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	sum := sha256.Sum256(raw)
	hash := hex.EncodeToString(sum[:])

	if hash == m.hash && m.runner.IsRunning() {
		return applyResult{Applied: false, Hash: hash}, nil
	}

	// Write the raw bytes FIRST, before touching the core. If the core then
	// refuses to start, the config stays on disk and the next agent boot
	// retries it (serve loads bin/config.json unconditionally) — a bad push
	// is a visible outage the panel can heal with a corrected push, never a
	// node silently running a stale config while believing it is current.
	// (xray.Process.Start re-writes the same file from the parsed Config;
	// that is harmless — the bytes are the render of the same document.)
	if err := writeFileAtomic(m.configPath, raw); err != nil {
		return applyResult{}, fmt.Errorf("write config: %w", err)
	}
	// From here the file on disk IS this hash, whatever happens to the core.
	m.hash = hash

	var cfg xray.Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return applyResult{}, fmt.Errorf("parse config: %w", err)
	}

	if m.runner.IsRunning() {
		// Stop's error is not fatal to the apply: Process.Stop only errors
		// when the process is already gone, and Start below surfaces any
		// real problem (e.g. ports still held) with a better message.
		_ = m.runner.Stop()
	}
	if err := m.runner.Start(&cfg); err != nil {
		// The written config is KEPT (see above): respond 500 to the panel
		// but leave bin/config.json in place so a reboot retries it.
		return applyResult{}, fmt.Errorf("start core: %w", err)
	}
	return applyResult{Applied: true, Hash: hash}, nil
}

// ApplySpeedLimits stores the panel's speed-limit sidecar document beside
// the core (bin/speedlimits.json), where the core's limiter watches it. The
// document is validated as the sidecar's shape before it touches disk — a
// malformed push must never replace a working rate table — and written
// only when its bytes differ, because the core keys its reload off the
// file's mtime and a gratuitous write would reload it every push. No core
// restart: the limiter picks the new table up on its own, exactly as on
// the panel's own core.
func (m *coreManager) ApplySpeedLimits(raw []byte) (bool, error) {
	var doc struct {
		Users []json.RawMessage `json:"users"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false, fmt.Errorf("parse speed limits: %w", err)
	}
	if doc.Users == nil {
		return false, fmt.Errorf("parse speed limits: missing users array")
	}
	path := filepath.Join(filepath.Dir(m.configPath), "speedlimits.json")
	if current, err := os.ReadFile(path); err == nil && string(current) == string(raw) {
		return false, nil
	}
	if err := writeFileAtomic(path, raw); err != nil {
		return false, fmt.Errorf("write speed limits: %w", err)
	}
	return true, nil
}

type speedLimitsResponse struct {
	Written bool `json:"written"`
}

func (a *agent) handleSpeedLimits(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "read body: "+err.Error())
		return
	}
	if len(raw) == 0 {
		writeError(w, http.StatusBadRequest, "empty speed limits body")
		return
	}
	written, err := a.mgr.ApplySpeedLimits(raw)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, speedLimitsResponse{Written: written})
}

// errCoreDown is returned by withAPI when there is no core API to talk to.
var errCoreDown = errors.New("xray core is not running")

// withAPI runs fn against a short-lived XrayAPI connected to the current
// core, under the manager mutex. User deltas and traffic reads go through
// the core's gRPC API — they never restart the core (node-plan.md, Part 2),
// so this is deliberately separate from Apply. Init before the call, Close
// after: the connection is per-request so a core restart can never leave a
// stale client pointing at a dead port.
func (m *coreManager) withAPI(fn func(api *xray.XrayAPI) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	port := m.runner.APIPort()
	if !m.runner.IsRunning() || port == 0 {
		return errCoreDown
	}
	api := &xray.XrayAPI{}
	if err := api.Init(port); err != nil {
		return fmt.Errorf("connect to core api: %w", err)
	}
	defer api.Close()
	return fn(api)
}

// AddUser forwards one account delta to the core.
func (m *coreManager) AddUser(protocol, inboundTag string, user map[string]any) error {
	return m.withAPI(func(api *xray.XrayAPI) error {
		return api.AddUser(protocol, inboundTag, user)
	})
}

// RemoveUser forwards one account removal to the core.
func (m *coreManager) RemoveUser(inboundTag, email string) error {
	return m.withAPI(func(api *xray.XrayAPI) error {
		return api.RemoveUser(inboundTag, email)
	})
}

// GetTraffic reads the core's counters, optionally resetting them. The two
// call shapes are kept separate at the HTTP layer (see the traffic handlers)
// even though they share this one method.
func (m *coreManager) GetTraffic(reset bool) ([]*xray.Traffic, []*xray.ClientTraffic, error) {
	var inbound []*xray.Traffic
	var clients []*xray.ClientTraffic
	err := m.withAPI(func(api *xray.XrayAPI) error {
		var err error
		inbound, clients, err = api.GetTraffic(reset)
		return err
	})
	return inbound, clients, err
}

// agent is the HTTP-facing half: the node config (for auth), the core
// manager, the auxiliary engine manager and limits enforcer (fix
// section 3), and the process start time for uptime reporting.
type agent struct {
	cfg     *nodeConfig
	mgr     *coreManager
	eng     *engineManager
	lim     *auxLimiter
	started time.Time
}

// handler builds the API mux. It is separate from the TLS server
// construction so tests can exercise the real handlers (auth included)
// behind a plain httptest server.
func (a *agent) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /node/v1/status", a.handleStatus)
	mux.HandleFunc("POST /node/v1/apply", a.handleApply)
	mux.HandleFunc("POST /node/v1/users/add", a.handleUserAdd)
	mux.HandleFunc("POST /node/v1/users/remove", a.handleUserRemove)
	mux.HandleFunc("GET /node/v1/traffic", a.handleTrafficGet)
	mux.HandleFunc("POST /node/v1/traffic/reset", a.handleTrafficReset)
	mux.HandleFunc("POST /node/v1/speedlimits", a.handleSpeedLimits)
	mux.HandleFunc("POST /node/v1/engines", a.handleEngines)
	mux.HandleFunc("POST /node/v1/auxlimits", a.handleAuxLimits)
	return a.authMiddleware(mux)
}

// authMiddleware requires `Authorization: Bearer <token>` on every route.
//
// The presented token is hashed and the HASHES are compared in constant
// time: the agent stores only the hash (see nodeConfig), so there is no
// plain token here to compare against — and comparing hashes is just as
// strong, because the token is 256 random bits. Constant-time comparison
// keeps the response timing from leaking how much of the hash matched.
func (a *agent) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "Bearer "
		h := r.Header.Get("Authorization")
		if len(h) <= len(prefix) || h[:len(prefix)] != prefix {
			writeError(w, http.StatusUnauthorized, "missing or malformed Authorization header")
			return
		}
		presented := hashToken(h[len(prefix):])
		if subtle.ConstantTimeCompare([]byte(presented), []byte(a.cfg.TokenHash)) != 1 {
			writeError(w, http.StatusUnauthorized, "invalid token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// writeJSON writes a plain JSON object — this is a machine API, not the
// panel UI, so there is deliberately no response envelope.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeError is the one error shape for the whole API: {"error": "..."}.
func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// writeAPIError maps an internal error to an HTTP status: a down core is a
// 503 (the agent is fine, the thing the panel wants is not up), anything
// else from the core API is a 500.
func writeAPIError(w http.ResponseWriter, err error) {
	if errors.Is(err, errCoreDown) {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeError(w, http.StatusInternalServerError, err.Error())
}

type statusResponse struct {
	Version    string `json:"version"`
	CoreUp     bool   `json:"coreUp"`
	ConfigHash string `json:"configHash"`
	APIPort    int    `json:"apiPort"`
	UptimeSec  int64  `json:"uptimeSec"`
	// Engines is the set of auxiliary engines this agent can actually
	// run — the ones whose binaries sit in bin/ (fix section 3). The
	// panel caches it on the node row and gates auxiliary inbound
	// targets on it, so an agent that lost a binary reports the loss
	// instead of silently accepting inbounds it cannot serve.
	Engines []string `json:"engines"`
}

func (a *agent) handleStatus(w http.ResponseWriter, r *http.Request) {
	engines := []string{}
	if a.eng != nil {
		engines = availableEngines(a.eng.binDir)
	}
	writeJSON(w, http.StatusOK, statusResponse{
		Version:    AgentVersion,
		CoreUp:     a.mgr.IsRunning(),
		ConfigHash: a.mgr.Hash(),
		APIPort:    a.mgr.APIPort(),
		UptimeSec:  int64(time.Since(a.started).Seconds()),
		Engines:    engines,
	})
}

type applyResponse struct {
	Applied bool   `json:"applied"`
	Hash    string `json:"hash"`
}

func (a *agent) handleApply(w http.ResponseWriter, r *http.Request) {
	// The body IS the config document, not a wrapper around it: the panel
	// renders the node's full Xray config and posts it verbatim, and the
	// hash is computed over exactly those raw bytes.
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "read body: "+err.Error())
		return
	}
	if len(raw) == 0 {
		writeError(w, http.StatusBadRequest, "empty config body")
		return
	}
	res, err := a.mgr.Apply(raw)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, applyResponse{Applied: res.Applied, Hash: res.Hash})
}

type userAddRequest struct {
	Protocol   string         `json:"protocol"`
	InboundTag string         `json:"inboundTag"`
	User       map[string]any `json:"user"`
}

func (a *agent) handleUserAdd(w http.ResponseWriter, r *http.Request) {
	var req userAddRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "parse body: "+err.Error())
		return
	}
	if req.InboundTag == "" || req.Protocol == "" || req.User == nil {
		writeError(w, http.StatusBadRequest, "protocol, inboundTag and user are required")
		return
	}
	if err := a.mgr.AddUser(req.Protocol, req.InboundTag, req.User); err != nil {
		writeAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

type userRemoveRequest struct {
	InboundTag string `json:"inboundTag"`
	Email      string `json:"email"`
}

func (a *agent) handleUserRemove(w http.ResponseWriter, r *http.Request) {
	var req userRemoveRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "parse body: "+err.Error())
		return
	}
	if req.InboundTag == "" || req.Email == "" {
		writeError(w, http.StatusBadRequest, "inboundTag and email are required")
		return
	}
	if err := a.mgr.RemoveUser(req.InboundTag, req.Email); err != nil {
		writeAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// trafficResponse mirrors XrayAPI.GetTraffic's two result sets, marshalled
// with the exact JSON field names of xray.Traffic / xray.ClientTraffic (the
// structs are encoded as-is; no field renaming happens here), plus the
// auxiliary engines' counters (fix section 3): AuxClientTraffics carries
// the sing-box per-user counters under the same fetch-then-reset
// discipline as the core's, and DaemonCounters carries the daemon
// families' CUMULATIVE per-user counters, which the panel folds against
// its persisted baselines (the reset below does not touch them).
type trafficResponse struct {
	InboundTraffics   []*xray.Traffic       `json:"inboundTraffics"`
	ClientTraffics    []*xray.ClientTraffic `json:"clientTraffics"`
	AuxClientTraffics []*xray.ClientTraffic `json:"auxClientTraffics"`
	DaemonCounters    []daemonCounter       `json:"daemonCounters"`
}

func (a *agent) handleTrafficGet(w http.ResponseWriter, r *http.Request) {
	// Step one of the two-step traffic discipline (see handleTrafficReset):
	// read the counters WITHOUT resetting them.
	inbound, clients, err := a.mgr.GetTraffic(false)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	// Normalise nil slices to []: the panel folds this JSON, and a null
	// would be one more edge for it to special-case for "no traffic yet".
	if inbound == nil {
		inbound = []*xray.Traffic{}
	}
	if clients == nil {
		clients = []*xray.ClientTraffic{}
	}
	resp := trafficResponse{InboundTraffics: inbound, ClientTraffics: clients,
		AuxClientTraffics: []*xray.ClientTraffic{}, DaemonCounters: []daemonCounter{}}
	if a.eng != nil {
		// The sing-box counters join the SAME two-step discipline: read
		// without reset here; the reset handler discards a reset-read.
		// A stats failure is reported but does not fail the core's half:
		// the panel folds what it got, and sing-box's counters keep
		// accumulating for the next fetch.
		if sbIn, sbClients, serr := a.eng.collectSingboxTraffic(r.Context()); serr != nil {
			fmt.Fprintf(os.Stderr, "vpn-ui-node: sing-box traffic fetch failed: %v\n", serr)
		} else {
			resp.InboundTraffics = append(resp.InboundTraffics, sbIn...)
			if sbClients != nil {
				resp.AuxClientTraffics = sbClients
			}
		}
		if counters, derr := a.eng.collectDaemonCounters(); derr != nil {
			fmt.Fprintf(os.Stderr, "vpn-ui-node: daemon traffic fetch failed: %v\n", derr)
		} else if counters != nil {
			resp.DaemonCounters = counters
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *agent) handleTrafficReset(w http.ResponseWriter, r *http.Request) {
	// Step two of the two-step traffic discipline (node-plan.md, Part 2):
	// the panel calls GET /traffic, folds the counters into its accounting,
	// and ONLY THEN calls this reset. GetTraffic(true) both reads and zeroes
	// the core's counters, and the read half is DISCARDED here — the discard
	// IS the reset. Splitting it this way mirrors the panel's local spill
	// discipline: if the panel crashes (or the network dies) between fetch
	// and reset, the counters are still in the core and the next fetch sees
	// them again. A single "fetch-and-reset" call would lose exactly those
	// bytes forever the moment anything between the two machines hiccuped.
	if _, _, err := a.mgr.GetTraffic(true); err != nil {
		writeAPIError(w, err)
		return
	}
	// The sing-box counters reset the same way (query-and-discard). The
	// daemon counters are cumulative and are NOT reset: the panel's
	// baselines are their reset.
	if a.eng != nil {
		if err := a.eng.resetSingboxTraffic(r.Context()); err != nil {
			fmt.Fprintf(os.Stderr, "vpn-ui-node: sing-box traffic reset failed: %v\n", err)
		}
	}
	writeJSON(w, http.StatusOK, map[string]bool{"reset": true})
}

// handleEngines applies one full auxiliary-state push (fix section 3):
// the body IS the engines document the panel rendered for this node.
func (a *agent) handleEngines(w http.ResponseWriter, r *http.Request) {
	if a.eng == nil {
		writeError(w, http.StatusServiceUnavailable, "engine manager is not running")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "read body: "+err.Error())
		return
	}
	if len(raw) == 0 {
		writeError(w, http.StatusBadRequest, "empty engines body")
		return
	}
	var doc enginesDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		writeError(w, http.StatusBadRequest, "parse engines document: "+err.Error())
		return
	}
	res, err := a.eng.ApplyEngines(&doc)
	if err != nil {
		// Partial application is reported, not hidden: the engines that
		// applied say so in the result, the error names the ones that
		// did not (their previous state keeps running).
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error": err.Error(), "result": res,
		})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type auxLimitsResponse struct {
	Written bool `json:"written"`
}

// handleAuxLimits stores one resolved limits push (fix section 3) and
// reconciles the node's shaping tree with it; the IP-limit worker
// reads the same stored document on its own cadence.
func (a *agent) handleAuxLimits(w http.ResponseWriter, r *http.Request) {
	if a.lim == nil {
		writeError(w, http.StatusServiceUnavailable, "aux limiter is not running")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "read body: "+err.Error())
		return
	}
	if len(raw) == 0 {
		writeError(w, http.StatusBadRequest, "empty aux limits body")
		return
	}
	var doc auxLimitsDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		writeError(w, http.StatusBadRequest, "parse aux limits: "+err.Error())
		return
	}
	written, err := a.lim.ApplyAuxLimits(&doc)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, auxLimitsResponse{Written: written})
}

// writeFileAtomic writes via a temp file in the same directory + rename, so
// a crash mid-write can never leave a truncated config.json behind for the
// next boot to choke on. The config carries inbound private keys and client
// credentials, hence 0600.
func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
