package service

import (
	"crypto/sha256"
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

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"gorm.io/gorm/clause"
)

// Mieru (inbound phase 2.10) — a managed-daemon protocol family.
//
// Mieru's server is a whole separate daemon: `mita` (github.com/enfein/mieru,
// GPL-3.0, pinned v3.40.0 — build/mieru/build.sh). Note the naming swap:
// the SERVER binary is `mita`, the CLIENT is `mieru`. Neither the Xray core
// nor the sing-box sidecar speaks the protocol, so — like telemt/ocserv —
// the panel renders, supervises and accounts the daemon itself:
//
//   - one `mita run` process per mieru inbound, in its own working
//     directory under bin/mieru/inbound-<id>/ (config JSON + UDS socket);
//   - config application is a full process restart per inbound: the
//     investigation battery found mita's apply/reload path did not
//     reliably take effect, while a restart always did;
//   - enforcement is the render: only ENABLED, non-depleted clients are
//     written as mita users, so a disabled or quota-dead account simply
//     is not in the config the restarted daemon loads;
//   - accounting polls `mita get metrics` over the inbound's UDS and
//     folds DELTAS of the cumulative per-user counters through the same
//     AddTraffic path as every other family (coefficient included).
//   - limits (fix section 2): the speed limit IS enforced, as a
//     per-inbound aggregate cap on the port via tc shaping
//     (sidecar_shape.go). The IP limit is NOT enforced for mieru, and
//     deliberately: `mita get connections` lists live sessions by
//     remote address with NO account attribution, and the metrics
//     carry per-account counters with no addresses, so no mita surface
//     ties a session to an account and any cut would be a guess that
//     can hit the wrong customer. The mieru form hint states this
//     rather than pretending otherwise (see sidecar_limits.go).
//
// mita hardening defaults are kept: the render never sets
// allowPrivateIP/allowLoopbackIP, so private/loopback targets stay
// refused, which is the production-correct posture.
//
// One upstream wart to know about: mita's metrics dump path is hard-coded
// to /var/lib/mita/metrics.pb, shared by every mita process on the host.
// The panel's own persisted baselines (model.MieruTrafficState) are per
// (inbound, user), so a panel restart neither double-counts nor loses
// bytes even though the dump is shared.

// MieruVersion is the pinned mieru release the bundled mita binary is
// built from (build/mieru/build.sh records the same pin + tarball hash).
const MieruVersion = "v3.40.0"

// mieruSettings is the panel-side settings shape of a mieru inbound:
// everything except the clients, which ride the standard clients[]
// entries (email identity, Password = the mita user password).
type mieruSettings struct {
	// Transport is "tcp", "udp" or "tcp+udp": which wires the inbound's
	// single listen port serves.
	Transport string `json:"transport"`
}

// mieruTransportProtocols expands the stored transport spelling into the
// mita portBinding protocol names, in render order (TCP first).
func mieruTransportProtocols(transport string) []string {
	switch strings.ToLower(strings.TrimSpace(transport)) {
	case "udp":
		return []string{"UDP"}
	case "tcp+udp", "udp+tcp":
		return []string{"TCP", "UDP"}
	default: // "tcp" and the absent/legacy spelling
		return []string{"TCP"}
	}
}

// IsMieruInbound reports whether this inbound belongs to the mieru
// daemon set: an ENABLED mieru inbound (mirrors IsSidecarInbound).
func IsMieruInbound(inbound *model.Inbound) bool {
	return inbound != nil && inbound.Enable && inbound.Protocol == model.Mieru
}

// IsMieruShaped is IsMieruInbound without the enable check — the save/apply
// paths' view: a mieru inbound must never reach the Xray API, enabled or not.
func IsMieruShaped(inbound *model.Inbound) bool {
	return inbound != nil && inbound.Protocol == model.Mieru
}

// RenderMieruConfig renders one inbound's mita server config JSON from the
// DB inbound + its ENABLED, non-depleted clients (the singboxClientEnabled
// filter: the entry's own flag AND the panel-wide account state). Clients
// without a password are omitted — mita cannot authenticate them. Returns
// the config bytes and the served user names (emails), sorted. Pure, so
// tests can drive it with fixtures.
func RenderMieruConfig(inbound *model.Inbound, clients []model.Client, enableByEmail map[string]bool) ([]byte, []string, error) {
	var st mieruSettings
	if strings.TrimSpace(inbound.Settings) != "" {
		// Only the transport key is read here; clients ride the parsed
		// clients argument, not this blob.
		var raw map[string]json.RawMessage
		if err := json.Unmarshal([]byte(inbound.Settings), &raw); err != nil {
			return nil, nil, fmt.Errorf("inbound %s: bad mieru settings: %w", inbound.Tag, err)
		}
		if b, ok := raw["transport"]; ok {
			_ = json.Unmarshal(b, &st.Transport)
		}
	}
	var users []map[string]any
	var names []string
	for _, c := range clients {
		if !singboxClientEnabled(c, enableByEmail) {
			continue
		}
		if c.Password == "" {
			continue
		}
		users = append(users, map[string]any{"name": c.Email, "password": c.Password})
		names = append(names, c.Email)
	}
	if len(users) == 0 {
		return nil, nil, nil
	}
	var bindings []map[string]any
	for _, proto := range mieruTransportProtocols(st.Transport) {
		bindings = append(bindings, map[string]any{"port": inbound.Port, "protocol": proto})
	}
	cfg := map[string]any{
		"portBindings": bindings,
		"users":        users,
		"loggingLevel": "INFO",
	}
	data, err := json.MarshalIndent(cfg, "", " ")
	if err != nil {
		return nil, nil, err
	}
	sort.Strings(names)
	return data, names, nil
}

// --- lifecycle ---------------------------------------------------------------

// MieruService owns the per-inbound mita child processes. The zero value
// is ready; the traffic job holds one, mirroring SingboxService.
type MieruService struct {
	inboundService InboundService
}

type mieruProc struct {
	cmd  *exec.Cmd
	hash [32]byte
}

var (
	mieruMu    sync.Mutex
	mieruProcs = map[int]*mieruProc{}
)

// absBinPath joins the bin folder with elem and resolves the result to
// an ABSOLUTE path (against the panel's own working directory).
//
// The managed-daemon families (mieru, trusttunnel) need this and the
// rest of the panel does not: they spawn their daemon with cmd.Dir set
// to the per-inbound work dir, and exec resolves a relative binary path
// against that Dir, not against the panel's cwd — so with the default
// relative bin folder ("bin", VPNUI_BIN_FOLDER unset) the child could
// never start: fork/exec bin/mita-linux-amd64: no such file or
// directory, retried forever by the sync loop. The same relative path
// was also baked into the daemon's own inputs (mita's config/socket env
// vars, the endpoint's TOML file arguments and the paths inside
// vpn.toml/hosts.toml), which the daemon likewise resolves against its
// own cwd. Resolving here, at the point of use, is the codebase's own
// idiom (xray/process.go does exactly this for the speed-limit sidecar
// path, custom_geo.go for its destination paths); config.GetBinFolderPath
// itself is deliberately left relative — its many other callers (xray
// config/geo paths, bundle extraction, the node agent) consume it from
// the panel process, where the relative form resolves correctly, and
// changing the shared getter would silently change all of them.
func absBinPath(elem ...string) string {
	parts := append([]string{config.GetBinFolderPath()}, elem...)
	p := filepath.Join(parts...)
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

// MieruBinaryPath resolves the mita binary: the bundled extraction first,
// then PATH (mirrors SingboxBinaryPath). The bundled path is absolute
// (see absBinPath): startLocked runs it with cmd.Dir set to the work
// dir, and the metrics runner inherits the panel cwd — both must find
// the same binary.
func MieruBinaryPath() string {
	p := absBinPath("mita-" + runtime.GOOS + "-" + runtime.GOARCH)
	if _, err := os.Stat(p); err == nil {
		return p
	}
	if lp, err := exec.LookPath("mita"); err == nil {
		return lp
	}
	return p
}

// mieruWorkDir is one inbound's daemon home: config JSON + UDS socket.
// Absolute (see absBinPath): it is the daemon's cmd.Dir AND the parent
// of the config/socket paths handed to the daemon via its environment.
func mieruWorkDir(inboundId int) string {
	return absBinPath("mieru", fmt.Sprintf("inbound-%d", inboundId))
}

func mieruConfigPath(inboundId int) string {
	return filepath.Join(mieruWorkDir(inboundId), "config.json")
}

func mieruSockPath(inboundId int) string {
	return filepath.Join(mieruWorkDir(inboundId), "mita.sock")
}

// loadMieruInbounds reads the current mieru set from the DB (enabled,
// local-target inbounds only — save validation keeps mieru local-only,
// and a node-only row is never rendered anywhere).
func (s *MieruService) loadMieruInbounds() ([]*model.Inbound, map[int][]model.Client, map[string]bool, error) {
	all, err := s.inboundService.GetAllInbounds()
	if err != nil {
		return nil, nil, nil, err
	}
	targetsByInbound, terr := loadAllInboundTargets(database.GetDB())
	if terr != nil {
		return nil, nil, nil, terr
	}
	var set []*model.Inbound
	clientsBy := map[int][]model.Client{}
	for _, ib := range all {
		if !IsMieruInbound(ib) {
			continue
		}
		if !targetsContain(targetsOfInbound(targetsByInbound, ib), 0) {
			continue
		}
		clients, err := s.inboundService.GetClients(ib)
		if err != nil {
			return nil, nil, nil, err
		}
		clientsBy[ib.Id] = clients
		set = append(set, ib)
	}
	enableByEmail, err := s.inboundService.EnableStateByEmail()
	if err != nil {
		return nil, nil, nil, err
	}
	return set, clientsBy, enableByEmail, nil
}

// SyncMieru reconciles the running mita processes with the DB: one process
// per mieru inbound, restarted (the only reliable apply path) whenever its
// rendered config changes. A failed render leaves that inbound's running
// process and its on-disk config untouched. Safe to call on every traffic
// tick: unchanged renders are a hash compare and nothing else.
func (s *MieruService) SyncMieru() {
	set, clientsBy, enableByEmail, err := s.loadMieruInbounds()
	if err != nil {
		logger.Warning("mieru daemon: load failed:", err)
		return
	}
	mieruMu.Lock()
	defer mieruMu.Unlock()
	alive := map[int]bool{}
	for _, ib := range set {
		alive[ib.Id] = true
		data, _, err := RenderMieruConfig(ib, clientsBy[ib.Id], enableByEmail)
		if err != nil {
			logger.Warning("mieru daemon: render failed (keeping previous config):", err)
			continue
		}
		if len(data) == 0 { // no servable users left: the daemon has nobody to serve
			s.stopLocked(ib.Id)
			continue
		}
		hash := sha256.Sum256(data)
		if p, ok := mieruProcs[ib.Id]; ok && p.cmd.ProcessState == nil && p.hash == hash {
			continue
		}
		// Validate BEFORE touching the live config/process: the render
		// must round-trip as a mita-shaped config with bindings+users.
		if err := checkMieruConfig(data); err != nil {
			logger.Warning("mieru daemon: config check failed (keeping previous config):", err)
			continue
		}
		dir := mieruWorkDir(ib.Id)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			logger.Warning("mieru daemon: workdir failed:", err)
			continue
		}
		if err := os.WriteFile(mieruConfigPath(ib.Id), data, 0o600); err != nil {
			logger.Warning("mieru daemon: write config failed:", err)
			continue
		}
		s.stopLocked(ib.Id)
		s.startLocked(ib.Id, hash)
	}
	// Inbounds that left the set (deleted/disabled) lose their daemon.
	for id := range mieruProcs {
		if !alive[id] {
			s.stopLocked(id)
		}
	}
}

// checkMieruConfig is the pre-flight the restart path runs so a bad render
// never replaces a working config: the bytes must parse as a mita server
// config carrying at least one port binding and one user.
func checkMieruConfig(data []byte) error {
	var cfg struct {
		PortBindings []map[string]any `json:"portBindings"`
		Users        []map[string]any `json:"users"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return err
	}
	if len(cfg.PortBindings) == 0 || len(cfg.Users) == 0 {
		return fmt.Errorf("mieru config has no port bindings or no users")
	}
	return nil
}

func (s *MieruService) startLocked(inboundId int, hash [32]byte) {
	bin := MieruBinaryPath()
	cmd := exec.Command(bin, "run")
	cmd.Dir = mieruWorkDir(inboundId)
	cmd.Env = append(os.Environ(),
		"MITA_CONFIG_JSON_FILE="+mieruConfigPath(inboundId),
		"MITA_UDS_PATH="+mieruSockPath(inboundId),
		"MITA_INSECURE_UDS=1",
	)
	cmd.Stdout = &mieruLogWriter{}
	cmd.Stderr = &mieruLogWriter{}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		logger.Warning("mieru daemon: start failed:", err)
		return
	}
	mieruProcs[inboundId] = &mieruProc{cmd: cmd, hash: hash}
	logger.Info("mieru daemon: started for inbound", inboundId, ", pid", cmd.Process.Pid)
	go func() {
		_ = cmd.Wait()
		mieruMu.Lock()
		if p, ok := mieruProcs[inboundId]; ok && p.cmd == cmd {
			delete(mieruProcs, inboundId)
		}
		mieruMu.Unlock()
	}()
}

func (s *MieruService) stopLocked(inboundId int) {
	p, ok := mieruProcs[inboundId]
	if !ok {
		return
	}
	delete(mieruProcs, inboundId)
	if p.cmd.Process != nil && p.cmd.ProcessState == nil {
		_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGTERM)
	}
	logger.Info("mieru daemon: stopped for inbound", inboundId)
}

// IsMieruRunning reports whether the inbound's mita child is alive.
func (s *MieruService) IsMieruRunning(inboundId int) bool {
	mieruMu.Lock()
	defer mieruMu.Unlock()
	p, ok := mieruProcs[inboundId]
	return ok && p.cmd.Process != nil && p.cmd.ProcessState == nil
}

// StopMieru stops every mita child (panel shutdown).
func (s *MieruService) StopMieru() {
	mieruMu.Lock()
	defer mieruMu.Unlock()
	for id := range mieruProcs {
		s.stopLocked(id)
	}
}

type mieruLogWriter struct{}

func (w *mieruLogWriter) Write(p []byte) (int, error) {
	for _, ln := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		if ln != "" {
			logger.Debug("mita: " + ln)
		}
	}
	return len(p), nil
}

// --- accounting --------------------------------------------------------------

// mieruUserCounters is one user's cumulative mita counters.
type mieruUserCounters struct {
	Up   int64
	Down int64
}

// parseMieruMetrics decodes `mita get metrics` output: a metrics JSON
// document whose "users" object maps each user name to its cumulative
// counters ({"DownloadBytes": N, "UploadBytes": M}). The command logs
// the JSON through mita's logger, so the document is located inside the
// output rather than assumed to be the whole of it.
func parseMieruMetrics(out []byte) (map[string]mieruUserCounters, error) {
	start := strings.Index(string(out), "{")
	end := strings.LastIndex(string(out), "}")
	if start < 0 || end < start {
		return nil, fmt.Errorf("no metrics JSON in mita output")
	}
	var doc struct {
		Users map[string]struct {
			DownloadBytes int64
			UploadBytes   int64
		} `json:"users"`
	}
	if err := json.Unmarshal([]byte(string(out)[start:end+1]), &doc); err != nil {
		return nil, err
	}
	res := make(map[string]mieruUserCounters, len(doc.Users))
	for name, u := range doc.Users {
		res[name] = mieruUserCounters{Up: u.UploadBytes, Down: u.DownloadBytes}
	}
	return res, nil
}

// mieruMetricsRunner fetches one inbound's metrics; a variable so tests
// can substitute a recorded response for the real `mita get metrics`.
var mieruMetricsRunner = func(inboundId int) (map[string]mieruUserCounters, error) {
	cmd := exec.Command(MieruBinaryPath(), "get", "metrics")
	cmd.Env = append(os.Environ(),
		"MITA_UDS_PATH="+mieruSockPath(inboundId),
		"MITA_INSECURE_UDS=1",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("mita get metrics: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return parseMieruMetrics(out)
}

// foldMieruDeltas turns cumulative counters into per-user traffic records
// stamped with the source inbound, given the persisted baselines. Pure:
// the caller persists the returned new baselines after a successful fold.
// A counter that went BACKWARDS (mita's metrics dump was wiped, so the
// daemon restarted from zero) folds as the new value, the mtproto
// discipline. Users the panel does not know are ignored — neither billed
// nor baselined. A user seen for the first time folds its full cumulative
// value: its daemon is panel-managed from birth, so the history IS new.
func foldMieruDeltas(inboundId int, current map[string]mieruUserCounters, prev map[string]mieruUserCounters, known map[string]bool) ([]*xray.ClientTraffic, map[string]mieruUserCounters) {
	newState := make(map[string]mieruUserCounters, len(current))
	var records []*xray.ClientTraffic
	names := make([]string, 0, len(current))
	for name := range current {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !known[name] {
			continue
		}
		cur := current[name]
		newState[name] = cur
		var du, dd int64
		if p, seen := prev[name]; seen {
			du, dd = cur.Up-p.Up, cur.Down-p.Down
			if du < 0 {
				du = cur.Up
			}
			if dd < 0 {
				dd = cur.Down
			}
		} else {
			du, dd = cur.Up, cur.Down
		}
		if du == 0 && dd == 0 {
			continue
		}
		records = append(records, &xray.ClientTraffic{Email: name, InboundId: inboundId, Up: du, Down: dd})
	}
	return records, newState
}

// CollectMieruTraffic is the traffic job's mieru poll: sync the daemons
// with the DB, then read each running daemon's cumulative counters and
// fold the deltas. Baselines persist in model.MieruTrafficState, so a
// panel restart neither double-counts nor loses bytes. Returns nil when
// no mieru daemon is running (the common case).
func (s *MieruService) CollectMieruTraffic() []*xray.ClientTraffic {
	s.SyncMieru()
	set, clientsBy, _, err := s.loadMieruInbounds()
	if err != nil {
		logger.Warning("mieru daemon: traffic load failed:", err)
		return nil
	}
	db := database.GetDB()
	var out []*xray.ClientTraffic
	for _, ib := range set {
		if !s.IsMieruRunning(ib.Id) {
			continue
		}
		current, err := mieruMetricsRunner(ib.Id)
		if err != nil {
			logger.Warning("mieru daemon: metrics failed for inbound", ib.Id, ":", err)
			continue
		}
		known := map[string]bool{}
		for _, c := range clientsBy[ib.Id] {
			known[c.Email] = true
		}
		prev := map[string]mieruUserCounters{}
		if db != nil {
			var rows []model.MieruTrafficState
			if err := db.Where("node_id = ? AND inbound_id = ?", 0, ib.Id).Find(&rows).Error; err == nil {
				for _, r := range rows {
					prev[r.Email] = mieruUserCounters{Up: r.Up, Down: r.Down}
				}
			}
		}
		records, newState := foldMieruDeltas(ib.Id, current, prev, known)
		if db != nil {
			for email, st := range newState {
				row := model.MieruTrafficState{NodeId: 0, InboundId: ib.Id, Email: email, Up: st.Up, Down: st.Down}
				if err := db.Clauses(clause.OnConflict{
					Columns:   []clause.Column{{Name: "node_id"}, {Name: "inbound_id"}, {Name: "email"}},
					DoUpdates: clause.AssignmentColumns([]string{"up", "down"}),
				}).Create(&row).Error; err != nil {
					logger.Warning("mieru daemon: persist traffic state failed:", err)
				}
			}
		}
		out = append(out, records...)
	}
	return out
}
