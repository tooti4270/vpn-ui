package service

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
)

// Sidecar speed limits (fix section 2) — per-INBOUND aggregate shaping
// for the inbounds the Xray core does not serve.
//
// The core enforces per-ACCOUNT rates in its patched limiter
// (speedlimit.go). Neither sing-box (v1.14.6) nor the mita and
// TrustTunnel daemons expose any per-user rate control at all, so the
// finest honest granularity off-core is the inbound's own port: an htb
// class on the egress device caps everything the port sends
// (download), and an ingress policer caps everything it receives
// (upload). The cap value is the inbound's own configured rate
// (inboundSpeedLimitRates — the same columns, the same KB/s→bytes/s
// conversion, the same "Limit After" arming, measured against the
// inbound's AGGREGATE client usage rather than one account's).
// Per-client rate overrides do not translate to a shared port and are
// not applied here; the form hints state the aggregate semantics
// exactly.
//
// Lifecycle mirrors the speedlimits sidecar's discipline: the desired
// set is recomputed from the DB on every worker tick and the tc tree
// is rebuilt ONLY when it changes (a rebuild resets the queues, so an
// unchanged tick must be a string compare and nothing else). The tree
// is entirely the panel's — root htb handle 1: plus the ingress qdisc
// on the default-route device — and a marker file records the device
// so a panel that died with rules installed tears them down on its
// next start instead of leaking them.

// portShape is one port's aggregate caps. A direction at 0 is uncapped
// and gets no class/filter in that direction.
type portShape struct {
	Port    int
	TCP     bool
	UDP     bool
	DownBps int64 // server -> client (egress htb)
	UpBps   int64 // client -> server (ingress police)
}

// shapeKey renders the desired set canonically: equal sets compare
// equal byte-for-byte, which is what makes the unchanged tick free.
func shapeKey(dev string, shapes []portShape) string {
	var b strings.Builder
	b.WriteString(dev)
	for _, s := range shapes {
		fmt.Fprintf(&b, "|%d:%t%t:%d:%d", s.Port, s.TCP, s.UDP, s.DownBps, s.UpBps)
	}
	return b.String()
}

// sidecarShapeProtocols reports which wire protocols an inbound's port
// carries, for filter construction.
func sidecarShapeProtocols(ib *model.Inbound) (tcp, udp bool) {
	switch {
	case ib.Protocol == model.TrustTunnel:
		return true, true // the endpoint listens on both, same port
	case ib.Protocol == model.Mieru:
		for _, p := range mieruTransportProtocols(mieruTransportOf(ib)) {
			if p == "TCP" {
				tcp = true
			} else {
				udp = true
			}
		}
		return tcp, udp
	case isGeckoHysteria(ib):
		return false, true // hysteria2 is UDP
	case ib.Protocol == model.ShadowTLS || ib.Protocol == model.Snell:
		return true, false
	default: // vless/vmess/trojan on a sidecar transport
		if streamNetworkOf(ib) == "quic" {
			return false, true
		}
		return true, false // http
	}
}

// mieruTransportOf extracts a mieru inbound's stored transport spelling.
func mieruTransportOf(ib *model.Inbound) string {
	var st mieruSettings
	if strings.TrimSpace(ib.Settings) != "" {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal([]byte(ib.Settings), &raw); err == nil {
			if b, ok := raw["transport"]; ok {
				_ = json.Unmarshal(b, &st.Transport)
			}
		}
	}
	return st.Transport
}

// desiredSidecarShapes computes the ports to shape for THIS server:
// see desiredSidecarShapesFor with the local target.
func desiredSidecarShapes(inboundSvc *InboundService) []portShape {
	return desiredSidecarShapesFor(inboundSvc, 0)
}

// desiredSidecarShapesFor computes the ports to shape for one target
// (0 = this server, otherwise a node id): every enabled inbound of the
// three sidecar families targeting it whose speed limiter resolves to
// a non-zero rate and is armed. Ports are merged most-restrictive-wins
// per direction (two inbounds cannot actually share a listen port, but
// the merge keeps the answer defined for a DB that says otherwise).
// The node variant (fix section 3) rides the aux-limits push; the plan
// is identical and the node's agent executes it with the same command
// builder (mirrored in cmd/vpn-ui-node).
func desiredSidecarShapesFor(inboundSvc *InboundService, targetId int) []portShape {
	all, err := inboundSvc.GetAllInbounds()
	if err != nil {
		logger.Warning("sidecar shaping: load inbounds failed:", err)
		return nil
	}
	targetsByInbound, terr := loadAllInboundTargets(database.GetDB())
	if terr != nil {
		logger.Warning("sidecar shaping: load targets failed:", terr)
		return nil
	}
	var usage map[string]int64
	byPort := make(map[int]*portShape)
	for _, ib := range all {
		if !IsSidecarInbound(ib) && !IsMieruInbound(ib) && !IsTrustTunnelInbound(ib) {
			continue
		}
		if !targetsContain(targetsOfInbound(targetsByInbound, ib), targetId) {
			continue
		}
		down, up := inboundSpeedLimitRates(ib)
		if down == 0 && up == 0 {
			continue
		}
		if ib.SpeedLimitAfter > 0 {
			// Armed by the inbound's aggregate usage: the sum of its
			// clients' cumulative counters, the same counters the core's
			// per-account arming reads (loadSpeedLimitUsage).
			if usage == nil {
				usage = loadSpeedLimitUsage()
			}
			clients, err := inboundSvc.GetClients(ib)
			if err != nil {
				continue
			}
			var total int64
			for _, c := range clients {
				total += usage[c.Email]
			}
			if total < ib.SpeedLimitAfter {
				continue
			}
		}
		tcp, udp := sidecarShapeProtocols(ib)
		s, ok := byPort[ib.Port]
		if !ok {
			s = &portShape{Port: ib.Port}
			byPort[ib.Port] = s
		}
		s.TCP = s.TCP || tcp
		s.UDP = s.UDP || udp
		s.DownBps = minNonZero(s.DownBps, down)
		s.UpBps = minNonZero(s.UpBps, up)
	}
	out := make([]portShape, 0, len(byPort))
	for _, s := range byPort {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

// --- tc plan (pure) ----------------------------------------------------------

// shapeCommands renders the full tc command list (argv per command)
// that installs the shaping tree for dev + shapes. Teardown is the
// caller's pair of qdisc deletes; this is setup only, and it is only
// ever run right after a teardown, so every add starts from empty.
func shapeCommands(dev string, shapes []portShape) [][]string {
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
			// The default class carries everything unshaped at a rate
			// no real NIC reaches: installing the tree must not change
			// any other traffic on the box.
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
				for _, proto := range shapeProtos(s) {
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
				for _, proto := range shapeProtos(s) {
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

// shapeProtos lists the IP protocol numbers a shape filters on.
func shapeProtos(s portShape) []int {
	var out []int
	if s.TCP {
		out = append(out, 6)
	}
	if s.UDP {
		out = append(out, 17)
	}
	return out
}

// shapeTeardownCommands removes the panel's tc tree from dev. Errors
// are expected when pieces are absent and are ignored by the caller.
func shapeTeardownCommands(dev string) [][]string {
	return [][]string{
		{"qdisc", "del", "dev", dev, "root"},
		{"qdisc", "del", "dev", dev, "ingress"},
	}
}

// --- application -------------------------------------------------------------

// shapeExec runs one external command; a variable so tests can record
// the plan instead of touching the host's tc.
var shapeExec = func(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}

var (
	shapeMu          sync.Mutex
	shapeAppliedKey  string
	shapeAppliedDev  string
	shapeFailedKey   string
	shapeRecoverDone bool
)

// shapeMarkerPath records the shaped device across panel restarts.
func shapeMarkerPath() string {
	return filepath.Join(config.GetBinFolderPath(), "sidecar-shape.state")
}

// defaultRouteDevice resolves the egress device shaping attaches to.
func defaultRouteDevice() (string, error) {
	out, err := shapeExec("ip", "route", "show", "default")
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

// SyncSidecarShaping reconciles the tc tree with the DB's desired set.
// Called on the sidecar-limit worker's tick; an unchanged desired set
// costs one string compare.
func SyncSidecarShaping(inboundSvc *InboundService) {
	shapeMu.Lock()
	defer shapeMu.Unlock()

	// Crash recovery, once per process: if a previous life installed a
	// tree (marker present) this life has not applied anything yet, so
	// tear the recorded device down before computing anything — the
	// desired-set pass below then rebuilds exactly what the DB wants.
	if !shapeRecoverDone {
		shapeRecoverDone = true
		if data, err := os.ReadFile(shapeMarkerPath()); err == nil {
			if dev := strings.TrimSpace(string(data)); dev != "" && shapeAppliedDev == "" {
				for _, args := range shapeTeardownCommands(dev) {
					_, _ = shapeExec("tc", args...)
				}
				_ = os.Remove(shapeMarkerPath())
			}
		}
	}

	shapes := desiredSidecarShapes(inboundSvc)
	if len(shapes) == 0 {
		if shapeAppliedDev != "" {
			for _, args := range shapeTeardownCommands(shapeAppliedDev) {
				_, _ = shapeExec("tc", args...)
			}
			shapeAppliedDev, shapeAppliedKey = "", ""
			_ = os.Remove(shapeMarkerPath())
		}
		return
	}
	dev, err := defaultRouteDevice()
	if err != nil {
		logger.Warning("sidecar shaping: no default route device:", err)
		return
	}
	key := shapeKey(dev, shapes)
	if key == shapeAppliedKey && dev == shapeAppliedDev {
		return
	}
	// Rebuild: teardown (ours or a previous set's) then setup. A failed
	// setup leaves the ports unshaped — never half-shaped by design:
	// teardown already ran, so the failure mode is "no caps", and the
	// failure is latched per desired-set so an unchanged tick does not
	// spam the log while an operator is not looking.
	teardownDev := shapeAppliedDev
	if teardownDev == "" {
		teardownDev = dev
	}
	for _, args := range shapeTeardownCommands(teardownDev) {
		_, _ = shapeExec("tc", args...)
	}
	if teardownDev != dev {
		for _, args := range shapeTeardownCommands(dev) {
			_, _ = shapeExec("tc", args...)
		}
	}
	for _, args := range shapeCommands(dev, shapes) {
		if out, err := shapeExec("tc", args...); err != nil {
			if shapeFailedKey != key {
				shapeFailedKey = key
				logger.Warning("sidecar shaping: tc", strings.Join(args, " "), "failed:", err, strings.TrimSpace(out))
			}
			shapeAppliedDev, shapeAppliedKey = "", ""
			_ = os.Remove(shapeMarkerPath())
			return
		}
	}
	shapeAppliedDev, shapeAppliedKey = dev, key
	shapeFailedKey = ""
	_ = os.WriteFile(shapeMarkerPath(), []byte(dev+"\n"), 0o644)
	logger.Info("sidecar shaping: applied caps on", dev, "for", len(shapes), "port(s)")
}
