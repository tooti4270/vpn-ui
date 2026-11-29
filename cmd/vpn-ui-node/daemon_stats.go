package main

// daemon_stats.go — the daemon families' traffic counters (fix
// section 3).
//
// Mieru's mita and the TrustTunnel endpoint keep CUMULATIVE per-user
// counters (process-lifetime for the endpoint, dump-persisted for
// mita), so unlike the core and sing-box they cannot join the
// fetch-then-reset discipline: the agent reports the cumulative values
// and the PANEL folds the deltas against its persisted per-(node,
// inbound, user) baselines — the same arrangement the panel's own
// local collectors use (web/service/mieru.go, trusttunnel.go), with
// the node id added to the baseline key. The parsers below mirror the
// panel's; in particular the TrustTunnel direction mapping is the
// empirically proven one (v1.3.1's "inbound" is the client's download,
// its "outbound" the upload — see the panel's trusttunnel.go family
// comment), applied HERE so the panel folds node counters with exactly
// the same code it folds local ones.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// daemonCounter is one user's cumulative counters on one daemon
// inbound, already folded into panel direction (Up/Down).
type daemonCounter struct {
	Engine    string `json:"engine"`
	InboundId int    `json:"inboundId"`
	Email     string `json:"email"`
	Up        int64  `json:"up"`
	Down      int64  `json:"down"`
}

// trusttunnelMetricsPort is the 127.0.0.1 metrics port of one
// inbound's endpoint — the same derivation the panel renders into
// vpn.toml (31000 + inbound id), part of the render contract.
func trusttunnelMetricsPort(inboundId int) int { return 31000 + inboundId }

// --- mieru (mita) -----------------------------------------------------------

// mitaMetricsRun fetches one inbound's cumulative per-user counters
// from its mita daemon. A variable so tests can substitute a recorded
// response (the panel's mieruMetricsRunner seam, mirrored).
var mitaMetricsRun = func(m *engineManager, inboundId int) (map[string][2]int64, error) {
	dir := m.daemonWorkDir(engineMieru, inboundId)
	cmd := exec.Command(m.binPath(engineMieru), "get", "metrics")
	cmd.Env = append(os.Environ(),
		"MITA_UDS_PATH="+filepath.Join(dir, "mita.sock"),
		"MITA_INSECURE_UDS=1",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("mita get metrics: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return parseMitaMetrics(out)
}

// parseMitaMetrics decodes `mita get metrics` output: a metrics JSON
// document whose "users" object maps each user name to its cumulative
// counters. The command logs the JSON through mita's logger, so the
// document is located inside the output. Returns email -> [up, down].
func parseMitaMetrics(out []byte) (map[string][2]int64, error) {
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
	res := make(map[string][2]int64, len(doc.Users))
	for name, u := range doc.Users {
		res[name] = [2]int64{u.UploadBytes, u.DownloadBytes}
	}
	return res, nil
}

// --- trusttunnel ------------------------------------------------------------

// ttClientsRun fetches one inbound's /clients rows from its endpoint.
// A variable so tests can substitute a recorded response.
var ttClientsRun = func(m *engineManager, inboundId int) ([]ttClientRow, error) {
	url := fmt.Sprintf("http://127.0.0.1:%d/clients", trusttunnelMetricsPort(inboundId))
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("trusttunnel /clients: %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	return parseTTClientRows(body)
}

// ttClientRow is one account's cumulative counters from the
// endpoint's /clients view, in panel direction.
type ttClientRow struct {
	Username string
	Up       int64
	Down     int64
}

// parseTTClientRows decodes the endpoint's GET /clients JSON.
// DIRECTION: v1.3.1's labels are empirically SWAPPED (proven on the
// panel side with controlled transfers) — the endpoint's "inbound" is
// the client's download and its "outbound" is the client's upload, so
// the fold maps inbound→Down and outbound→Up. Rows with an empty
// username are unauthenticated sessions and are skipped.
func parseTTClientRows(out []byte) ([]ttClientRow, error) {
	var doc []struct {
		Username string `json:"username"`
		Inbound  int64  `json:"inbound"`
		Outbound int64  `json:"outbound"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, err
	}
	rows := make([]ttClientRow, 0, len(doc))
	for _, u := range doc {
		if u.Username == "" {
			continue
		}
		rows = append(rows, ttClientRow{Username: u.Username, Up: u.Outbound, Down: u.Inbound})
	}
	return rows, nil
}

// collectDaemonCounters reads every running daemon's cumulative
// per-user counters. A daemon whose metrics surface fails is skipped
// with the error joined into the result — its counters keep
// accumulating and the next fetch sees them, so a transient failure
// costs a tick, never bytes.
func (m *engineManager) collectDaemonCounters() ([]daemonCounter, error) {
	m.mu.Lock()
	mitaIds := make([]int, 0, len(m.mitaProcs))
	for id, st := range m.mitaProcs {
		if st.proc.IsRunning() {
			mitaIds = append(mitaIds, id)
		}
	}
	ttIds := make([]int, 0, len(m.ttProcs))
	for id, st := range m.ttProcs {
		if st.proc.IsRunning() {
			ttIds = append(ttIds, id)
		}
	}
	m.mu.Unlock()

	var out []daemonCounter
	var errs []string
	for _, id := range mitaIds {
		users, err := mitaMetricsRun(m, id)
		if err != nil {
			errs = append(errs, fmt.Sprintf("mieru inbound %d: %v", id, err))
			continue
		}
		for email, ud := range users {
			out = append(out, daemonCounter{Engine: engineMieru, InboundId: id, Email: email, Up: ud[0], Down: ud[1]})
		}
	}
	for _, id := range ttIds {
		rows, err := ttClientsRun(m, id)
		if err != nil {
			errs = append(errs, fmt.Sprintf("trusttunnel inbound %d: %v", id, err))
			continue
		}
		// One account can hold several session rows: sum them, as the
		// panel's own parseTrustTunnelClients does — the fold keys
		// counters by account, so per-row entries would drop all but
		// the last session's bytes.
		byUser := map[string]*daemonCounter{}
		var names []string
		for _, r := range rows {
			c, ok := byUser[r.Username]
			if !ok {
				c = &daemonCounter{Engine: engineTrustTunnel, InboundId: id, Email: r.Username}
				byUser[r.Username] = c
				names = append(names, r.Username)
			}
			c.Up += r.Up
			c.Down += r.Down
		}
		sort.Strings(names)
		for _, n := range names {
			out = append(out, *byUser[n])
		}
	}
	if len(errs) > 0 {
		return out, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return out, nil
}
