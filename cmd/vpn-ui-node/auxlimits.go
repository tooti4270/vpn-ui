package main

// auxlimits.go — the section-2 limits, on nodes (fix section 3).
//
// On the panel server the sidecar limits are enforced by the panel
// itself (web/service/sidecar_limits.go, sidecar_shape.go): the IP cap
// through the sing-box Clash API's account-attributed connection view,
// the speed cap as a per-inbound tc aggregate on the inbound's port.
// On a node those surfaces are the NODE's, so the agent runs the same
// two enforcers locally, driven by the limits document the panel
// pushes (POST /node/v1/auxlimits): the caps arrive RESOLVED (the
// panel's resolveIPLimit / inboundSpeedLimitRates ran there — policy
// stays panel-side; the agent only enforces). The planner and the tc
// plan below mirror the panel's, the way decoy.go mirrors the ingress
// fallback: the semantics are one feature with two enforcement
// points, and the agent does not import the panel's service package.
//
// Mieru and TrustTunnel carry shapes (their speed caps) but no IP
// caps: neither daemon's live view attributes a session to an
// account, on a node exactly as on the panel — documented in the
// panel's mieru.go / trusttunnel.go, not re-litigated here.

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// auxLimitsDoc is the node's resolved auxiliary limits as the panel
// computes them: per-inbound IP caps for the sing-box family and
// per-port speed shapes for all three families.
type auxLimitsDoc struct {
	IPCaps []auxIPCapInbound `json:"ipCaps"`
	Shapes []auxShape        `json:"shapes"`
}

// auxIPCapInbound is one sing-box inbound's resolved per-account caps.
// ConnTags names every connection tag the inbound's sessions appear
// under in the Clash view (shadowtls sessions ride its detour tag).
type auxIPCapInbound struct {
	Tag      string              `json:"tag"`
	ConnTags []string            `json:"connTags"`
	Caps     map[string]auxIPCap `json:"caps"`
}

// auxIPCap is one account's resolved cap on one inbound.
type auxIPCap struct {
	Limit    int    `json:"limit"`
	Strategy string `json:"strategy"` // "reject" | "accept" (panel-resolved)
}

// auxShape is one port's aggregate speed caps (0 = uncapped direction).
type auxShape struct {
	Port    int   `json:"port"`
	TCP     bool  `json:"tcp"`
	UDP     bool  `json:"udp"`
	DownBps int64 `json:"downBps"`
	UpBps   int64 `json:"upBps"`
}

// auxLimiter owns the node's auxiliary limit state: the last pushed
// document, the shaping tree it installed, and the IP-limit worker.
type auxLimiter struct {
	mu        sync.Mutex
	binDir    string
	doc       *auxLimitsDoc
	shapeKey  string
	shapeDev  string
	failedKey string
	recovered bool
}

func newAuxLimiter(binDir string) *auxLimiter {
	return &auxLimiter{binDir: binDir}
}

func (l *auxLimiter) docPath() string { return filepath.Join(l.binDir, "auxlimits.json") }

// ApplyAuxLimits stores a pushed limits document and reconciles the
// shaping tree with it. The document persists (bin/auxlimits.json) so
// a node reboot re-applies the caps without waiting for the panel.
// Returns whether the stored document changed.
func (l *auxLimiter) ApplyAuxLimits(doc *auxLimitsDoc) (bool, error) {
	if doc == nil {
		doc = &auxLimitsDoc{}
	}
	data, err := json.Marshal(doc)
	if err != nil {
		return false, err
	}
	l.mu.Lock()
	changed := true
	if cur, err := os.ReadFile(l.docPath()); err == nil && string(cur) == string(data) {
		changed = false
	}
	l.doc = doc
	l.mu.Unlock()
	if changed {
		if err := writeFileAtomic(l.docPath(), data); err != nil {
			return false, fmt.Errorf("write aux limits: %w", err)
		}
	}
	l.syncShaping()
	return changed, nil
}

// Recover re-applies the persisted limits document after an agent
// restart (shaping tree + worker state). A missing document is the
// common case (no aux inbounds ever targeted this node).
func (l *auxLimiter) Recover() {
	raw, err := os.ReadFile(l.docPath())
	if err != nil || len(raw) == 0 {
		return
	}
	var doc auxLimitsDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		fmt.Fprintf(os.Stderr, "vpn-ui-node: persisted aux limits do not parse: %v\n", err)
		return
	}
	if _, err := l.ApplyAuxLimits(&doc); err != nil {
		fmt.Fprintf(os.Stderr, "vpn-ui-node: persisted aux limits failed to apply: %v\n", err)
	}
}

// --- IP limit worker --------------------------------------------------------

// auxClashBase is a variable so tests can point the client at a
// fixture server. Production: the node's sing-box Clash controller.
var auxClashBase = fmt.Sprintf("http://127.0.0.1:%d", singboxClashPort)

var auxClashHTTPClient = &http.Client{Timeout: 5 * time.Second}

// auxClashConnection is one live connection from the Clash view, with
// the account name the panel-built sing-box's clashapi-user patch
// exposes (an unpatched binary decodes "" and the row is ignored —
// attribution is never guessed).
type auxClashConnection struct {
	ID       string
	Tag      string
	User     string
	SourceIP string
	Start    time.Time
}

func fetchAuxClashConnections() ([]auxClashConnection, error) {
	resp, err := auxClashHTTPClient.Get(auxClashBase + "/connections")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("clash api /connections: %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	var doc struct {
		Connections []struct {
			ID       string `json:"id"`
			Metadata struct {
				Type     string `json:"type"`
				User     string `json:"user"`
				SourceIP string `json:"sourceIP"`
			} `json:"metadata"`
			Start time.Time `json:"start"`
		} `json:"connections"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	out := make([]auxClashConnection, 0, len(doc.Connections))
	for _, c := range doc.Connections {
		tag := c.Metadata.Type
		if i := strings.Index(tag, "/"); i >= 0 {
			tag = tag[i+1:]
		}
		out = append(out, auxClashConnection{
			ID: c.ID, Tag: tag, User: c.Metadata.User,
			SourceIP: c.Metadata.SourceIP, Start: c.Start,
		})
	}
	return out, nil
}

func closeAuxClashConnection(id string) error {
	req, err := http.NewRequest(http.MethodDelete, auxClashBase+"/connections/"+id, nil)
	if err != nil {
		return err
	}
	resp, err := auxClashHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("clash api close %s: %s", id, resp.Status)
	}
	return nil
}

func isLoopbackIP(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.IsLoopback()
}

// planAuxIPLimitCuts is the panel planner's mirror (planIPLimitCuts
// in web/service/sidecar_limits.go): given the live connections and
// the resolved caps by connection tag, decide which connections to
// close. "reject" keeps the earliest addresses, "accept" the newest;
// unattributed, uncapped and loopback connections are never cut.
func planAuxIPLimitCuts(conns []auxClashConnection, capsByTag map[string]map[string]auxIPCap) []auxClashConnection {
	type groupKey struct{ tag, user string }
	type ipInfo struct {
		earliest time.Time
		conns    []auxClashConnection
	}
	groups := make(map[groupKey]map[string]*ipInfo)
	for _, c := range conns {
		if c.User == "" || isLoopbackIP(c.SourceIP) {
			continue
		}
		byTag, ok := capsByTag[c.Tag]
		if !ok {
			continue
		}
		if _, ok := byTag[c.User]; !ok {
			continue
		}
		k := groupKey{c.Tag, c.User}
		g, ok := groups[k]
		if !ok {
			g = make(map[string]*ipInfo)
			groups[k] = g
		}
		info, ok := g[c.SourceIP]
		if !ok {
			info = &ipInfo{earliest: c.Start}
			g[c.SourceIP] = info
		}
		if c.Start.Before(info.earliest) {
			info.earliest = c.Start
		}
		info.conns = append(info.conns, c)
	}
	keys := make([]groupKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].tag != keys[j].tag {
			return keys[i].tag < keys[j].tag
		}
		return keys[i].user < keys[j].user
	})
	var cuts []auxClashConnection
	for _, k := range keys {
		capInfo := capsByTag[k.tag][k.user]
		g := groups[k]
		if len(g) <= capInfo.Limit {
			continue
		}
		ips := make([]string, 0, len(g))
		for ip := range g {
			ips = append(ips, ip)
		}
		sort.Slice(ips, func(i, j int) bool {
			if !g[ips[i]].earliest.Equal(g[ips[j]].earliest) {
				return g[ips[i]].earliest.Before(g[ips[j]].earliest)
			}
			return ips[i] < ips[j]
		})
		var doomed []string
		if capInfo.Strategy == "accept" {
			doomed = ips[:len(ips)-capInfo.Limit]
		} else {
			doomed = ips[capInfo.Limit:]
		}
		for _, ip := range doomed {
			cuts = append(cuts, g[ip].conns...)
		}
	}
	return cuts
}

// enforceIPLimitsOnce runs one IP-limit pass over the node's sing-box.
// A no-op when nobody is capped or the Clash view is unreachable
// (sing-box down: connections are gone with it, nothing to cut).
func (l *auxLimiter) enforceIPLimitsOnce() {
	l.mu.Lock()
	doc := l.doc
	l.mu.Unlock()
	if doc == nil || len(doc.IPCaps) == 0 {
		return
	}
	capsByTag := make(map[string]map[string]auxIPCap)
	for _, in := range doc.IPCaps {
		if len(in.Caps) == 0 {
			continue
		}
		for _, tag := range in.ConnTags {
			capsByTag[tag] = in.Caps
		}
	}
	if len(capsByTag) == 0 {
		return
	}
	conns, err := fetchAuxClashConnections()
	if err != nil {
		return // sing-box not up (yet): nothing live to enforce against
	}
	for _, c := range planAuxIPLimitCuts(conns, capsByTag) {
		if err := closeAuxClashConnection(c.ID); err != nil {
			fmt.Fprintf(os.Stderr, "vpn-ui-node: aux ip limit: close connection %s of %s on %s failed: %v\n", c.ID, c.User, c.Tag, err)
			continue
		}
		fmt.Fprintf(os.Stderr, "vpn-ui-node: aux ip limit: closed connection of %s on inbound %s from %s (cap %d, strategy %s)\n",
			c.User, c.Tag, c.SourceIP, capsByTag[c.Tag][c.User].Limit, capsByTag[c.Tag][c.User].Strategy)
	}
}

// RunIPLimitWorker is the enforcement loop cmdServe runs for the
// agent's lifetime: one pass every 10 seconds, the panel worker's
// cadence (SidecarLimitJob).
func (l *auxLimiter) RunIPLimitWorker() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		l.enforceIPLimitsOnce()
	}
}

// --- tc shaping -------------------------------------------------------------

// auxShapeExec runs one external command; a variable so tests can
// record the plan instead of touching the host's tc (the panel's
// shapeExec seam, mirrored).
var auxShapeExec = func(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}

// auxShapeKey renders the desired set canonically: equal sets compare
// equal byte-for-byte, which is what makes an unchanged push free.
func auxShapeKey(dev string, shapes []auxShape) string {
	var b strings.Builder
	b.WriteString(dev)
	for _, s := range shapes {
		fmt.Fprintf(&b, "|%d:%t%t:%d:%d", s.Port, s.TCP, s.UDP, s.DownBps, s.UpBps)
	}
	return b.String()
}

func auxShapeProtos(s auxShape) []int {
	var out []int
	if s.TCP {
		out = append(out, 6)
	}
	if s.UDP {
		out = append(out, 17)
	}
	return out
}

// auxShapeCommands renders the full tc command list installing the
// shaping tree for dev + shapes — the panel plan's mirror
// (shapeCommands in web/service/sidecar_shape.go): root htb with an
// unshaped default class for download, an ingress policer for upload.
// Setup only; the caller tears down first, so every add starts empty.
func auxShapeCommands(dev string, shapes []auxShape) [][]string {
	var cmds [][]string
	anyDown, anyUp := false, false
	for _, s := range shapes {
		if s.DownBps > 0 {
			anyDown = true
		}
		if s.UpBps > 0 {
			anyUp = true
		}
	}
	prio := 1
	if anyDown {
		cmds = append(cmds,
			[]string{"qdisc", "add", "dev", dev, "root", "handle", "1:", "htb", "default", "999"},
			[]string{"class", "add", "dev", dev, "parent", "1:", "classid", "1:999", "htb", "rate", "100000mbit", "ceil", "100000mbit"},
		)
		for i, s := range shapes {
			if s.DownBps == 0 {
				continue
			}
			minor := strconv.Itoa(10 + i)
			rate := fmt.Sprintf("%dbps", s.DownBps)
			cmds = append(cmds, []string{"class", "add", "dev", dev, "parent", "1:", "classid", "1:" + minor, "htb", "rate", rate, "ceil", rate})
			for _, fam := range []string{"ip", "ipv6"} {
				for _, proto := range auxShapeProtos(s) {
					cmds = append(cmds, []string{"filter", "add", "dev", dev, "parent", "1:", "protocol", fam,
						"priority", strconv.Itoa(prio), "u32",
						"match", "ip", "protocol", strconv.Itoa(proto), "0xff",
						"match", "ip", "sport", strconv.Itoa(s.Port), "0xffff",
						"flowid", "1:" + minor})
					prio++
				}
			}
		}
	}
	if anyUp {
		cmds = append(cmds, []string{"qdisc", "add", "dev", dev, "handle", "ffff:", "ingress"})
		for _, s := range shapes {
			if s.UpBps == 0 {
				continue
			}
			burst := s.UpBps / 2
			if burst < 16384 {
				burst = 16384
			}
			if burst > 1048576 {
				burst = 1048576
			}
			for _, fam := range []string{"ip", "ipv6"} {
				for _, proto := range auxShapeProtos(s) {
					cmds = append(cmds, []string{"filter", "add", "dev", dev, "parent", "ffff:", "protocol", fam,
						"priority", strconv.Itoa(prio), "u32",
						"match", "ip", "dport", strconv.Itoa(s.Port), "0xffff",
						"match", "ip", "protocol", strconv.Itoa(proto), "0xff",
						"police", "rate", fmt.Sprintf("%dbps", s.UpBps), "burst", strconv.FormatInt(burst, 10), "drop"})
					prio++
				}
			}
		}
	}
	return cmds
}

func auxShapeTeardownCommands(dev string) [][]string {
	return [][]string{
		{"qdisc", "del", "dev", dev, "root"},
		{"qdisc", "del", "dev", dev, "ingress"},
	}
}

func (l *auxLimiter) shapeMarkerPath() string {
	return filepath.Join(l.binDir, "node-shape.state")
}

func auxDefaultRouteDevice() (string, error) {
	out, err := auxShapeExec("ip", "route", "show", "default")
	if err != nil {
		return "", err
	}
	fields := strings.Fields(out)
	for i, x := range fields {
		if x == "dev" && i+1 < len(fields) {
			return fields[i+1], nil
		}
	}
	return "", fmt.Errorf("no default route device in %q", strings.TrimSpace(out))
}

// syncShaping reconciles the node's tc tree with the stored document
// — the panel SyncSidecarShaping discipline, mirrored: crash recovery
// once per process via the marker file, rebuild only on change.
func (l *auxLimiter) syncShaping() {
	l.mu.Lock()
	defer l.mu.Unlock()

	if !l.recovered {
		l.recovered = true
		if data, err := os.ReadFile(l.shapeMarkerPath()); err == nil {
			if dev := strings.TrimSpace(string(data)); dev != "" && l.shapeDev == "" {
				for _, args := range auxShapeTeardownCommands(dev) {
					_, _ = auxShapeExec("tc", args...)
				}
				_ = os.Remove(l.shapeMarkerPath())
			}
		}
	}

	var shapes []auxShape
	if l.doc != nil {
		shapes = l.doc.Shapes
	}
	if len(shapes) == 0 {
		if l.shapeDev != "" {
			for _, args := range auxShapeTeardownCommands(l.shapeDev) {
				_, _ = auxShapeExec("tc", args...)
			}
			l.shapeDev, l.shapeKey = "", ""
			_ = os.Remove(l.shapeMarkerPath())
		}
		return
	}
	dev, err := auxDefaultRouteDevice()
	if err != nil {
		fmt.Fprintf(os.Stderr, "vpn-ui-node: aux shaping: no default route device: %v\n", err)
		return
	}
	key := auxShapeKey(dev, shapes)
	if key == l.shapeKey && dev == l.shapeDev {
		return
	}
	teardownDev := l.shapeDev
	if teardownDev == "" {
		teardownDev = dev
	}
	for _, args := range auxShapeTeardownCommands(teardownDev) {
		_, _ = auxShapeExec("tc", args...)
	}
	if teardownDev != dev {
		for _, args := range auxShapeTeardownCommands(dev) {
			_, _ = auxShapeExec("tc", args...)
		}
	}
	for _, args := range auxShapeCommands(dev, shapes) {
		if out, err := auxShapeExec("tc", args...); err != nil {
			if l.failedKey != key {
				l.failedKey = key
				fmt.Fprintf(os.Stderr, "vpn-ui-node: aux shaping: tc %s failed: %v %s\n", strings.Join(args, " "), err, strings.TrimSpace(out))
			}
			l.shapeDev, l.shapeKey = "", ""
			_ = os.Remove(l.shapeMarkerPath())
			return
		}
	}
	l.shapeDev, l.shapeKey = dev, key
	l.failedKey = ""
	_ = os.WriteFile(l.shapeMarkerPath(), []byte(dev+"\n"), 0o644)
}
