package service

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
)

// Sidecar IP limits (fix section 2) — per-client IP caps for the inbounds
// the Xray core does not serve.
//
// On core inbounds the patched core enforces the cap at admission from
// the speedlimits.json sidecar (speedlimit.go). Sidecar and daemon
// traffic never traverses the core, so each engine is enforced through
// whatever live control surface IT exposes — and only as far as that
// surface honestly reaches:
//
//   - sing-box inbounds (quic/http transports, shadowtls, snell, gecko
//     Hysteria2): the Clash API the render enables on loopback lists
//     every live connection with its account name (the panel build's
//     clashapi-user patch — build/singbox/build.sh), its source address
//     and its start time, and DELETE /connections/{id} closes exactly
//     one connection. The worker below polls that view and closes the
//     connections that put an account over its cap, honouring the
//     inbound's strategy with the core's own semantics: "reject" keeps
//     the earliest addresses and cuts the newcomers, "accept" keeps the
//     newest and cuts the established ones. Enforcement latency is one
//     poll cycle (the worker's cron), not admission time — the one
//     honest difference from the core, and the form hints say so.
//   - TrustTunnel inbounds: NOT enforced. Probed live (2026-11-28),
//     the endpoint's /clients view never joins an account to its live
//     addresses: the account's row carries the byte counters with
//     ip:null and sessions:0 while the address/session half appears
//     only on an anonymous row. Full evidence in trusttunnel.go.
//   - Mieru inbounds: NOT enforced. Probed live (2026-11-28), mita's
//     connection view (`mita get connections`) lists sessions by
//     remote address with NO account column, and its metrics carry
//     per-account byte counters with no addresses — no surface ties a
//     session to an account, so any cut would be a guess that can hit
//     the wrong customer. Documented here and in the mieru form hint
//     rather than faked.
//
// The cap and strategy themselves are NOT re-derived here: they are the
// same resolveIPLimit / normIPLimitStrategy the core sidecar publishes,
// resolved per (inbound, client). The cross-inbound per-account merge
// the core applies cannot be enforced from one engine's connection
// list, so the worker enforces, for connections arriving on inbound X,
// exactly the cap X's own policy assigns — the core still enforces its
// merged view on core inbounds.

// sidecarIPCap is one client's resolved IP limit on one sidecar inbound.
type sidecarIPCap struct {
	Limit    int
	Strategy string
}

// sidecarIPCaps resolves the capped clients of ONE sidecar inbound:
// email -> cap, for clients carrying a cap from their own LimitIP or
// the inbound default (resolveIPLimit). Uncapped clients are absent.
func sidecarIPCaps(inbound *model.Inbound, clients []model.Client) map[string]sidecarIPCap {
	out := make(map[string]sidecarIPCap)
	for _, c := range clients {
		if strings.TrimSpace(c.Email) == "" {
			continue
		}
		capN := resolveIPLimit(inbound, speedLimitClient{email: c.Email, ipLimit: c.LimitIP})
		if capN <= 0 {
			continue
		}
		out[c.Email] = sidecarIPCap{Limit: capN, Strategy: normIPLimitStrategy(inbound)}
	}
	return out
}

// --- sing-box Clash API ------------------------------------------------------

// clashConnection is one live connection from the sidecar's Clash API.
// User is the field the panel build's clashapi-user patch adds; on an
// unpatched binary it decodes as "" and the planner ignores the row —
// attribution is never guessed.
type clashConnection struct {
	ID       string
	Tag      string // inbound tag (the part after "/" in metadata.type)
	User     string
	SourceIP string
	Start    time.Time
}

type clashConnectionsResponse struct {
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

// clashAPIBase is a variable so tests can point the client at a fixture
// server. Production value: the loopback controller the render enables.
var clashAPIBase = fmt.Sprintf("http://127.0.0.1:%d", SingboxClashPort)

var clashHTTPClient = &http.Client{Timeout: 5 * time.Second}

// fetchClashConnections reads the sidecar's live connection view.
func fetchClashConnections() ([]clashConnection, error) {
	resp, err := clashHTTPClient.Get(clashAPIBase + "/connections")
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
	var doc clashConnectionsResponse
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	out := make([]clashConnection, 0, len(doc.Connections))
	for _, c := range doc.Connections {
		tag := c.Metadata.Type
		if i := strings.Index(tag, "/"); i >= 0 {
			tag = tag[i+1:]
		}
		out = append(out, clashConnection{
			ID: c.ID, Tag: tag, User: c.Metadata.User,
			SourceIP: c.Metadata.SourceIP, Start: c.Start,
		})
	}
	return out, nil
}

// closeClashConnection closes exactly one live connection.
func closeClashConnection(id string) error {
	req, err := http.NewRequest(http.MethodDelete, clashAPIBase+"/connections/"+id, nil)
	if err != nil {
		return err
	}
	resp, err := clashHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("clash api close %s: %s", id, resp.Status)
	}
	return nil
}

// isLoopbackIP reports whether an address is this box itself. The
// panel's own probes and the shadowtls loopback detour present as
// loopback; they are not customer devices and never count toward a cap
// (the same exclusion CheckClientIpJob applies to the access log).
func isLoopbackIP(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.IsLoopback()
}

// planIPLimitCuts is the worker's pure core: given the live connections
// and the caps by inbound tag, decide which connections to close, and
// collect every observed (account -> source addresses) pair for the
// panel's client-IP telemetry.
//
// Connections with no account name, on an inbound the caps do not know,
// or from loopback are never cut. Addresses are ordered by their
// earliest connection start (ties broken by address, so the plan is
// deterministic): "reject" keeps the first Limit addresses and cuts the
// rest; "accept" keeps the last Limit and cuts the earlier ones — the
// core's two strategies, restated over the observed set.
func planIPLimitCuts(conns []clashConnection, capsByTag map[string]map[string]sidecarIPCap) (cuts []clashConnection, observed map[string][]string) {
	type groupKey struct{ tag, user string }
	type ipInfo struct {
		earliest time.Time
		conns    []clashConnection
	}
	groups := make(map[groupKey]map[string]*ipInfo)
	observed = make(map[string][]string)
	seenObs := make(map[string]map[string]bool)
	for _, c := range conns {
		if c.User == "" || isLoopbackIP(c.SourceIP) {
			continue
		}
		if !seenObs[c.User][c.SourceIP] {
			if seenObs[c.User] == nil {
				seenObs[c.User] = make(map[string]bool)
			}
			seenObs[c.User][c.SourceIP] = true
			observed[c.User] = append(observed[c.User], c.SourceIP)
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
	for user, ips := range observed {
		sort.Strings(ips)
		observed[user] = ips
	}
	// Deterministic group order for the cut list (and its log lines).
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
		if capInfo.Strategy == ipLimitStrategyAccept {
			doomed = ips[:len(ips)-capInfo.Limit]
		} else {
			doomed = ips[capInfo.Limit:]
		}
		for _, ip := range doomed {
			cuts = append(cuts, g[ip].conns...)
		}
	}
	return cuts, observed
}

// sidecarConnTags lists the connection tags under which an inbound's
// live connections appear in the Clash view. Most families are direct:
// the connection carries the inbound's own tag. ShadowTLS is the
// exception (live-verified 2026-11-28): its listener only authenticates
// and detours, so the tracked connection belongs to the detour
// shadowsocks inbound the render generates beside it, tagged
// <inbound tag>-ss (renderShadowTLS) — with the account's name and the
// real source address intact. The caps must be registered under that
// tag too or a shadowtls account's connections never match.
func sidecarConnTags(ib *model.Inbound) []string {
	tags := []string{ib.Tag}
	if ib.Protocol == model.ShadowTLS {
		tags = append(tags, ib.Tag+"-ss")
	}
	return tags
}

// EnforceSingboxIPLimits runs one IP-limit pass over the sing-box
// sidecar: fetch the live connections, close the over-limit ones, log
// every cut, and return the observed account -> addresses map for the
// caller's telemetry write. A no-op (nil, nil) when the sidecar is not
// running or nobody on it is capped.
func (s *SingboxService) EnforceSingboxIPLimits() (map[string][]string, error) {
	if !s.IsSingboxRunning() {
		return nil, nil
	}
	render := s.CurrentRender()
	if render == nil {
		return nil, nil
	}
	set, clientsBy, enableByEmail, err := s.loadSidecarInbounds()
	if err != nil {
		return nil, err
	}
	capsByTag := make(map[string]map[string]sidecarIPCap)
	for _, ib := range set {
		if _, known := render.Tags[ib.Tag]; !known {
			continue
		}
		var enabled []model.Client
		for _, c := range clientsBy[ib.Id] {
			if singboxClientEnabled(c, enableByEmail) {
				enabled = append(enabled, c)
			}
		}
		if caps := sidecarIPCaps(ib, enabled); len(caps) > 0 {
			for _, tag := range sidecarConnTags(ib) {
				capsByTag[tag] = caps
			}
		}
	}
	if len(capsByTag) == 0 {
		return nil, nil
	}
	conns, err := fetchClashConnections()
	if err != nil {
		return nil, err
	}
	cuts, observed := planIPLimitCuts(conns, capsByTag)
	for _, c := range cuts {
		if err := closeClashConnection(c.ID); err != nil {
			logger.Warning("sidecar ip limit: close connection", c.ID, "of", c.User, "on", c.Tag, "failed:", err)
			continue
		}
		logger.Warning("sidecar ip limit: closed connection of", c.User, "on inbound", c.Tag,
			"from", c.SourceIP, "(cap", capsByTag[c.Tag][c.User].Limit, ", strategy", capsByTag[c.Tag][c.User].Strategy, ")")
	}
	return observed, nil
}
