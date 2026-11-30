package main

// engines.go — the auxiliary engine supervision (fix section 3).
//
// Until section 3 the auxiliary inbound families — the sing-box engine
// (QUIC/HTTP transports, shadowtls, snell, gecko Hysteria2), the mita
// daemon (mieru) and the TrustTunnel endpoint — existed only inside the
// panel server. This file is their node twin: the panel renders the
// node's complete auxiliary state (exactly as it renders the Xray
// config — the agent contains no inbound logic of its own) and pushes
// it as one document; the manager here writes it out and supervises the
// engine processes with the same discipline the panel applies locally:
//
//   - sing-box: one process; the pushed config is validated with
//     `sing-box check` BEFORE it touches the live file, applied by
//     SIGHUP reload when the bytes changed, and the process stops when
//     the pushed set is empty. TLS material the render references by
//     relative path (singbox-certs/<tag>.crt) rides in the document's
//     Files and is written under bin/ first; sing-box runs with its
//     working directory at bin/ so the relative paths resolve there.
//   - mita / trusttunnel endpoint: one process per inbound, in
//     bin/mieru/inbound-<id>/ resp. bin/trusttunnel/inbound-<id>/,
//     restarted when that inbound's pushed payload changes, stopped
//     when it leaves the set.
//
// Everything the manager applies is persisted (the sing-box config
// itself, the daemon documents, the written files), so a node reboot
// re-applies the last pushed state without waiting for the panel —
// the same contract bin/config.json gives the Xray core.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
)

// Engine names, as reported by GET /node/v1/status and as the panel's
// capability gate spells them. The set is derived from which engine
// binaries actually sit in bin/ — an agent whose install predates an
// engine (or a partial node.sh run) reports only what it can run, and
// the panel refuses auxiliary targets it cannot serve.
const (
	engineSingbox     = "singbox"
	engineMieru       = "mieru"
	engineTrustTunnel = "trusttunnel"
)

// engineBinaryName is the on-disk name of one engine's binary in bin/.
// The names match the panel's own (corebundle), so node.sh installs
// the very files the panel extracts for itself.
func engineBinaryName(engine string) string {
	switch engine {
	case engineSingbox:
		return "sing-box-" + runtime.GOOS + "-" + runtime.GOARCH
	case engineMieru:
		return "mita-" + runtime.GOOS + "-" + runtime.GOARCH
	case engineTrustTunnel:
		return "trusttunnel-endpoint-" + runtime.GOOS + "-" + runtime.GOARCH
	}
	return ""
}

// availableEngines lists the engines whose binaries are present in
// binDir, in canonical order.
func availableEngines(binDir string) []string {
	out := []string{}
	for _, e := range []string{engineSingbox, engineMieru, engineTrustTunnel} {
		if st, err := os.Stat(filepath.Join(binDir, engineBinaryName(e))); err == nil && !st.IsDir() {
			out = append(out, e)
		}
	}
	return out
}

// --- pushed documents -------------------------------------------------------

// enginesDoc is the node's complete auxiliary state as the panel
// renders it: one entry per engine family. A nil Singbox stops the
// sing-box process; an empty Inbounds list stops that family's
// daemons. The document is the aux twin of the Xray config push — full
// state every time, idempotent by hash on this side.
type enginesDoc struct {
	Singbox     *singboxDoc `json:"singbox,omitempty"`
	Mieru       *daemonDoc  `json:"mieru,omitempty"`
	TrustTunnel *daemonDoc  `json:"trusttunnel,omitempty"`
}

// singboxDoc is one sing-box payload: the rendered config document plus
// the files it references (TLS cert/key PEM under singbox-certs/).
// An empty Config means "no sing-box inbounds on this node": stop.
type singboxDoc struct {
	Config json.RawMessage   `json:"config,omitempty"`
	Files  map[string]string `json:"files,omitempty"`
}

// daemonDoc is one daemon family's payload: the per-inbound payloads.
type daemonDoc struct {
	Inbounds []daemonInbound `json:"inbounds"`
}

// daemonInbound is one inbound's daemon payload. Mieru carries its
// mita config document in Config; TrustTunnel carries its TOML files
// plus cert.pem/key.pem in Files.
type daemonInbound struct {
	Id     int               `json:"id"`
	Config json.RawMessage   `json:"config,omitempty"`
	Files  map[string]string `json:"files,omitempty"`
}

// enginesResult reports what one ApplyEngines call changed, per engine.
type enginesResult struct {
	Singbox     bool `json:"singboxApplied"`
	Mieru       bool `json:"mieruApplied"`
	TrustTunnel bool `json:"trusttunnelApplied"`
}

// --- process supervision ----------------------------------------------------

// bgProc is one supervised background process: the panel's proc
// bookkeeping (start in its own process group, SIGTERM the group to
// stop, SIGHUP to reload) restated for the agent's engines.
type bgProc struct {
	cmd *exec.Cmd
}

// procSpec describes one background process to start.
type procSpec struct {
	Bin  string
	Args []string
	Dir  string
	Env  []string
	Tag  string
}

func startBgProc(spec procSpec) (*bgProc, error) {
	cmd := exec.Command(spec.Bin, spec.Args...)
	cmd.Dir = spec.Dir
	if spec.Env != nil {
		cmd.Env = spec.Env
	}
	cmd.Stdout = &engineLogWriter{tag: spec.Tag}
	cmd.Stderr = &engineLogWriter{tag: spec.Tag}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &bgProc{cmd: cmd}
	go func() { _ = cmd.Wait() }()
	return p, nil
}

func (p *bgProc) IsRunning() bool {
	return p != nil && p.cmd != nil && p.cmd.Process != nil && p.cmd.ProcessState == nil
}

func (p *bgProc) Stop() {
	if !p.IsRunning() {
		return
	}
	_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGTERM)
}

func (p *bgProc) Reload() error {
	if !p.IsRunning() {
		return fmt.Errorf("process is not running")
	}
	return p.cmd.Process.Signal(syscall.SIGHUP)
}

type engineLogWriter struct{ tag string }

func (w *engineLogWriter) Write(b []byte) (int, error) {
	for _, ln := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		if ln != "" {
			fmt.Fprintf(os.Stderr, "vpn-ui-node: %s: %s\n", w.tag, ln)
		}
	}
	return len(b), nil
}

// daemonState is one running daemon process and the hash of the
// payload it was started from.
type daemonState struct {
	proc *bgProc
	hash string
}

// engineManager owns the node's engine processes and the applied-state
// hashes. Like coreManager, all operations serialise through one
// mutex: an apply restarting sing-box while a traffic read queries its
// stats port is exactly the race the lock exists to prevent.
type engineManager struct {
	mu     sync.Mutex
	binDir string

	sbProc *bgProc
	sbHash string // hex sha256 of the applied sing-box config ("" = none applied)

	mitaProcs map[int]*daemonState
	ttProcs   map[int]*daemonState

	// Seams for tests: the sing-box config check and the process
	// starter. Production values are wired by newEngineManager.
	runCheck  func(bin, cfgPath, dir string) error
	startProc func(spec procSpec) (*bgProc, error)
}

func newEngineManager(binDir string) *engineManager {
	return &engineManager{
		binDir:    binDir,
		mitaProcs: map[int]*daemonState{},
		ttProcs:   map[int]*daemonState{},
		runCheck: func(bin, cfgPath, dir string) error {
			cmd := exec.Command(bin, "check", "-c", cfgPath)
			cmd.Dir = dir
			out, err := cmd.CombinedOutput()
			if err != nil {
				return fmt.Errorf("sing-box check: %w (%s)", err, strings.TrimSpace(string(out)))
			}
			return nil
		},
		startProc: startBgProc,
	}
}

func (m *engineManager) binPath(engine string) string {
	return filepath.Join(m.binDir, engineBinaryName(engine))
}

func (m *engineManager) singboxConfigPath() string {
	return filepath.Join(m.binDir, "singbox.json")
}

func hashBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ApplyEngines makes doc the node's running auxiliary state. Each
// engine is applied independently — one engine's failure (a missing
// binary, a config its check rejects) never blocks the others, and a
// failed engine keeps its previous state, mirroring the panel's local
// "a bad render never touches the running process" discipline. The
// returned error joins every engine's failure; the panel logs it and
// its next tick retries.
func (m *engineManager) ApplyEngines(doc *enginesDoc) (enginesResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var res enginesResult
	var errs []string
	if changed, err := m.applySingboxLocked(doc.Singbox); err != nil {
		errs = append(errs, "singbox: "+err.Error())
	} else {
		res.Singbox = changed
	}
	if changed, err := m.applyDaemonsLocked(engineMieru, doc.Mieru); err != nil {
		errs = append(errs, "mieru: "+err.Error())
	} else {
		res.Mieru = changed
	}
	if changed, err := m.applyDaemonsLocked(engineTrustTunnel, doc.TrustTunnel); err != nil {
		errs = append(errs, "trusttunnel: "+err.Error())
	} else {
		res.TrustTunnel = changed
	}
	// Persist the daemon documents for boot recovery (the sing-box
	// config persists itself). Written even on a partial failure: the
	// document is the panel's intent, and a reboot re-applying it is
	// the same retry the panel's next tick would make.
	_ = writeJSONFile(m.daemonDocPath(engineMieru), doc.Mieru)
	_ = writeJSONFile(m.daemonDocPath(engineTrustTunnel), doc.TrustTunnel)
	if len(errs) > 0 {
		return res, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return res, nil
}

func (m *engineManager) daemonDocPath(engine string) string {
	return filepath.Join(m.binDir, engine+"-doc.json")
}

// applySingboxLocked reconciles the sing-box process with the pushed
// payload. Caller holds m.mu.
func (m *engineManager) applySingboxLocked(doc *singboxDoc) (bool, error) {
	var config []byte
	var files map[string]string
	if doc != nil {
		config = doc.Config
		files = doc.Files
	}
	if len(config) == 0 || !singboxConfigHasInbounds(config) {
		// Empty set: stop the process and drop the persisted config,
		// so a reboot does not revive inbounds the panel has removed.
		changed := m.sbProc.IsRunning() || m.sbHash != ""
		m.stopSingboxLocked()
		_ = os.Remove(m.singboxConfigPath())
		return changed, nil
	}
	hash := hashBytes(config)
	if hash == m.sbHash && m.sbProc.IsRunning() {
		return false, nil
	}
	bin := m.binPath(engineSingbox)
	if _, err := os.Stat(bin); err != nil {
		return false, fmt.Errorf("sing-box binary missing in bin/: %w", err)
	}
	// Referenced files (TLS material) land BEFORE the config that
	// names them, under bin/ exactly as the render's relative paths
	// expect.
	for rel, content := range files {
		dest := filepath.Join(m.binDir, filepath.Clean("/"+rel))
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return false, fmt.Errorf("write engine file %s: %w", rel, err)
		}
		mode := os.FileMode(0o644)
		if strings.HasSuffix(rel, ".key") {
			mode = 0o600
		}
		if err := writeFileAtomic(dest, []byte(content)); err == nil {
			_ = os.Chmod(dest, mode)
		} else {
			return false, fmt.Errorf("write engine file %s: %w", rel, err)
		}
	}
	// Validate BEFORE touching the live config/process (the panel's
	// local discipline): check a temp copy, then install.
	tmp := m.singboxConfigPath() + ".tmp"
	if err := writeFileAtomic(tmp, config); err != nil {
		return false, fmt.Errorf("write sing-box config: %w", err)
	}
	if err := m.runCheck(bin, tmp, m.binDir); err != nil {
		_ = os.Remove(tmp)
		return false, err
	}
	if err := os.Rename(tmp, m.singboxConfigPath()); err != nil {
		return false, fmt.Errorf("install sing-box config: %w", err)
	}
	m.sbHash = hash
	if m.sbProc.IsRunning() {
		// SIGHUP reloads in-process (the panel's proven local path);
		// a failed reload falls back to a full restart.
		if err := m.sbProc.Reload(); err != nil {
			m.stopSingboxLocked()
			return true, m.startSingboxLocked(bin)
		}
		return true, nil
	}
	return true, m.startSingboxLocked(bin)
}

func (m *engineManager) startSingboxLocked(bin string) error {
	proc, err := m.startProc(procSpec{
		Bin:  bin,
		Args: []string{"run", "-c", m.singboxConfigPath()},
		Dir:  m.binDir,
		Tag:  "sing-box",
	})
	if err != nil {
		return fmt.Errorf("start sing-box: %w", err)
	}
	m.sbProc = proc
	return nil
}

func (m *engineManager) stopSingboxLocked() {
	if m.sbProc != nil {
		m.sbProc.Stop()
		m.sbProc = nil
	}
	m.sbHash = ""
}

// singboxConfigHasInbounds reports whether a sing-box config document
// carries at least one inbound. An unparseable document counts as
// non-empty: it goes to `sing-box check`, whose verdict is the honest
// one, rather than being read here as "stop".
func singboxConfigHasInbounds(config []byte) bool {
	var doc struct {
		Inbounds []json.RawMessage `json:"inbounds"`
	}
	if err := json.Unmarshal(config, &doc); err != nil {
		return true
	}
	return len(doc.Inbounds) > 0
}

// applyDaemonsLocked reconciles one daemon family's processes with
// the pushed payload. Caller holds m.mu.
func (m *engineManager) applyDaemonsLocked(engine string, doc *daemonDoc) (bool, error) {
	procs := m.mitaProcs
	if engine == engineTrustTunnel {
		procs = m.ttProcs
	}
	var payloads []daemonInbound
	if doc != nil {
		payloads = doc.Inbounds
	}
	changed := false
	alive := map[int]bool{}
	var errs []string
	for _, in := range payloads {
		alive[in.Id] = true
		hash := daemonPayloadHash(in)
		if cur, ok := procs[in.Id]; ok && cur.hash == hash && cur.proc.IsRunning() {
			continue
		}
		if err := m.startDaemonLocked(engine, in, hash); err != nil {
			errs = append(errs, fmt.Sprintf("inbound %d: %v", in.Id, err))
			continue
		}
		changed = true
	}
	// Inbounds that left the set lose their daemon AND their workdir:
	// the directory holds the inbound's rendered credentials, and a
	// node that no longer serves the inbound should not keep them on
	// disk (a re-created inbound with the same id re-renders fresh
	// files on its next apply anyway).
	for id, st := range procs {
		if !alive[id] {
			st.proc.Stop()
			delete(procs, id)
			_ = os.RemoveAll(m.daemonWorkDir(engine, id))
			changed = true
		}
	}
	if len(errs) > 0 {
		return changed, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return changed, nil
}

// daemonPayloadHash is the restart key of one daemon payload: its
// config document plus its files, in name order.
func daemonPayloadHash(in daemonInbound) string {
	h := sha256.New()
	h.Write(in.Config)
	names := make([]string, 0, len(in.Files))
	for name := range in.Files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		h.Write([]byte(name))
		h.Write([]byte(in.Files[name]))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// startDaemonLocked (re)starts one inbound's daemon from its payload.
// Caller holds m.mu.
func (m *engineManager) startDaemonLocked(engine string, in daemonInbound, hash string) error {
	bin := m.binPath(engine)
	if _, err := os.Stat(bin); err != nil {
		return fmt.Errorf("%s binary missing in bin/: %w", engine, err)
	}
	procs := m.mitaProcs
	if engine == engineTrustTunnel {
		procs = m.ttProcs
	}
	if cur, ok := procs[in.Id]; ok {
		cur.proc.Stop()
		delete(procs, in.Id)
	}
	dir := m.daemonWorkDir(engine, in.Id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("daemon workdir: %w", err)
	}
	var spec procSpec
	switch engine {
	case engineMieru:
		cfgPath := filepath.Join(dir, "config.json")
		if err := writeFileAtomic(cfgPath, in.Config); err != nil {
			return fmt.Errorf("write mita config: %w", err)
		}
		spec = procSpec{
			Bin:  bin,
			Args: []string{"run"},
			Dir:  dir,
			Env: append(os.Environ(),
				"MITA_CONFIG_JSON_FILE="+cfgPath,
				"MITA_UDS_PATH="+filepath.Join(dir, "mita.sock"),
				"MITA_INSECURE_UDS=1",
			),
			Tag: "mita",
		}
	case engineTrustTunnel:
		for name, content := range in.Files {
			mode := os.FileMode(0o600)
			if name == "cert.pem" {
				mode = 0o644
			}
			dest := filepath.Join(dir, filepath.Base(name))
			if err := writeFileAtomic(dest, []byte(content)); err != nil {
				return fmt.Errorf("write endpoint file %s: %w", name, err)
			}
			_ = os.Chmod(dest, mode)
		}
		spec = procSpec{
			Bin:  bin,
			Args: []string{filepath.Join(dir, "vpn.toml"), filepath.Join(dir, "hosts.toml")},
			Dir:  dir,
			Tag:  "trusttunnel",
		}
	default:
		return fmt.Errorf("unknown engine %q", engine)
	}
	proc, err := m.startProc(spec)
	if err != nil {
		return fmt.Errorf("start %s daemon: %w", engine, err)
	}
	procs[in.Id] = &daemonState{proc: proc, hash: hash}
	return nil
}

func (m *engineManager) daemonWorkDir(engine string, inboundId int) string {
	name := "mieru"
	if engine == engineTrustTunnel {
		name = "trusttunnel"
	}
	return filepath.Join(m.binDir, name, fmt.Sprintf("inbound-%d", inboundId))
}

// Recover re-applies the persisted auxiliary state after an agent
// (re)start: the sing-box config file if it carries inbounds, and the
// persisted daemon documents. Failures are logged, never fatal — the
// API still comes up and the panel's next push heals the node, the
// same contract as the persisted Xray config.
func (m *engineManager) Recover() {
	// Assemble the FULL document from every persisted piece first:
	// ApplyEngines treats an unmentioned engine as an empty set, so
	// recovering engine-by-engine would stop the ones not yet read.
	full := &enginesDoc{}
	if raw, err := os.ReadFile(m.singboxConfigPath()); err == nil && len(raw) > 0 && singboxConfigHasInbounds(raw) {
		full.Singbox = &singboxDoc{Config: raw}
	}
	for _, engine := range []string{engineMieru, engineTrustTunnel} {
		raw, err := os.ReadFile(m.daemonDocPath(engine))
		if err != nil || len(raw) == 0 {
			continue
		}
		var doc daemonDoc
		if err := json.Unmarshal(raw, &doc); err != nil {
			fmt.Fprintf(os.Stderr, "vpn-ui-node: persisted %s document does not parse: %v\n", engine, err)
			continue
		}
		if engine == engineMieru {
			full.Mieru = &doc
		} else {
			full.TrustTunnel = &doc
		}
	}
	if full.Singbox == nil && full.Mieru == nil && full.TrustTunnel == nil {
		return
	}
	if _, err := m.ApplyEngines(full); err != nil {
		fmt.Fprintf(os.Stderr, "vpn-ui-node: persisted engine state failed to apply: %v\n", err)
	}
}

// SingboxRunning reports whether the sing-box process is alive (the
// traffic collector's gate).
func (m *engineManager) SingboxRunning() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sbProc.IsRunning()
}

// writeJSONFile persists a small JSON document atomically.
func writeJSONFile(path string, v any) error {
	if v == nil {
		return os.Remove(path)
	}
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data)
}
