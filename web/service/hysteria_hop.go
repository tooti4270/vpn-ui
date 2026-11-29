package service

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
)

// Hysteria2 port hopping, server side (inbound phase 1.9).
//
// INVESTIGATION (bundled core, `xray run -test` against the Xray binary
// this panel ships — 26.11.9 in the dev tree):
//   - a hysteria inbound with finalmask quicParams.udpHop validates, but
//     udpHop is a CLIENT-side expression: the inbound still listens only
//     on its own port. The core has no native server-side hop listener.
//   - finalmask udp type "gecko" is REJECTED by the core
//     ("unknown config id: gecko"); only "salamander" validates there.
//     Gecko inbounds are therefore served by the sing-box sidecar
//     instead (fix section 1, web/service/singbox.go) — the form offers
//     both, and the runtime follows the mask.
//
// So the hop range is delivered to clients by the subscription layer
// (sub/hysteria_hop.go) and the SERVER side is this panel-managed
// nftables REDIRECT, following the fork's existing firewall precedent
// (web/service/nftables.go regenerates the `ip vpn` table for the VPN
// family on every apply). The hop rules live in their OWN table
// (ip vpnui_hyhop) so the VPN regeneration can never clobber them and
// vice versa. SyncHyHopRules rebuilds the whole table from the DB, so
// update/delete/disable all converge to "no row, no rule" with no
// per-inbound bookkeeping. It is called from AddInbound/UpdateInbound/
// DelInbound for LOCAL hysteria inbounds only: node inbounds are the
// node operator's firewall problem (the panel cannot run nft there),
// which the report for 1.9 states explicitly. The REDIRECT is
// runtime-agnostic — it forwards to the inbound's listen port, so a
// gecko (sidecar) Hy2 inbound hops exactly like a core one.

const hyHopTable = "vpnui_hyhop"
const hyHopFile = "/etc/vpn-ui/hyhop.nft"

// hyHopRun executes a host command; a variable so tests can stub it.
var hyHopRun = func(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

type hyHopInbound struct {
	ListenPort int
	Start      int
	End        int
}

// parseHyHopPorts validates a "start:end" hop range from Settings JSON.
func parseHyHopPorts(settings string) (int, int, bool) {
	var m map[string]any
	if err := json.Unmarshal([]byte(settings), &m); err != nil {
		return 0, 0, false
	}
	raw, _ := m["hopPorts"].(string)
	parts := strings.Split(strings.TrimSpace(raw), ":")
	if len(parts) != 2 {
		return 0, 0, false
	}
	start, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
	end, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err1 != nil || err2 != nil || start < 1 || end > 65535 || start >= end {
		return 0, 0, false
	}
	return start, end, true
}

// buildHyHopNFT renders the full managed table for the given hop
// inbounds (sorted for determinism). Pure: tested without touching nft.
//
// Two chains carry the same REDIRECT rules on purpose: PREROUTING only
// sees packets arriving from the wire, so a client running on the panel
// host itself (an operator's on-box test, a local relay) would bypass
// the hop range entirely — locally originated packets traverse OUTPUT,
// never PREROUTING. The OUTPUT chain gives those packets the identical
// redirect, so a hop port behaves the same from on-box and off-box.
func buildHyHopNFT(hops []hyHopInbound) string {
	sort.Slice(hops, func(i, j int) bool { return hops[i].ListenPort < hops[j].ListenPort })
	var b strings.Builder
	b.WriteString("# panel-managed Hysteria2 port hopping (vpn-ui) — do not edit\n")
	fmt.Fprintf(&b, "table ip %s {\n", hyHopTable)
	for _, chain := range []string{"prerouting", "output"} {
		fmt.Fprintf(&b, "  chain %s {\n", chain)
		fmt.Fprintf(&b, "    type nat hook %s priority dstnat; policy accept;\n", chain)
		for _, h := range hops {
			fmt.Fprintf(&b, "    udp dport %d-%d redirect to :%d\n", h.Start, h.End, h.ListenPort)
		}
		b.WriteString("  }\n")
	}
	b.WriteString("}\n")
	return b.String()
}

// SyncHyHopRules rebuilds the panel-managed hop REDIRECT table from the
// current DB state. Best-effort: failures are logged, never fatal to the
// inbound write that triggered the sync.
func SyncHyHopRules() {
	db := database.GetDB()
	if db == nil {
		return
	}
	var inbounds []*model.Inbound
	if err := db.Model(model.Inbound{}).
		Where("enable = ? AND node_id = 0", true).Find(&inbounds).Error; err != nil {
		logger.Warning("hyhop: listing inbounds failed: ", err)
		return
	}
	var hops []hyHopInbound
	for _, inb := range inbounds {
		if !model.IsHysteria(inb.Protocol) {
			continue
		}
		if start, end, ok := parseHyHopPorts(inb.Settings); ok {
			hops = append(hops, hyHopInbound{ListenPort: inb.Port, Start: start, End: end})
		}
	}
	if len(hops) == 0 {
		// No hop inbounds left: drop the managed table entirely (this is
		// also the delete/disable path — removal is just "rebuild with
		// the inbound gone").
		_ = hyHopRun("nft", "delete", "table", "ip", hyHopTable)
		_ = os.Remove(hyHopFile)
		return
	}
	if err := os.MkdirAll("/etc/vpn-ui", 0o755); err != nil {
		logger.Warning("hyhop: mkdir failed: ", err)
		return
	}
	script := "delete table ip " + hyHopTable + "\n" + buildHyHopNFT(hops)
	if err := os.WriteFile(hyHopFile, []byte(script), 0o644); err != nil {
		logger.Warning("hyhop: writing rules failed: ", err)
		return
	}
	// The leading delete makes the file idempotent; its failure (table
	// absent) must not stop the load, so load via a shell-free two-step:
	// try the file as-is and ignore the outcome's delete error by using
	// `nft -f` on a version without the delete when the table is absent.
	if err := hyHopRun("nft", "-f", hyHopFile); err != nil {
		// Retry without the delete line (first-ever apply).
		_ = os.WriteFile(hyHopFile, []byte(buildHyHopNFT(hops)), 0o644)
		if err2 := hyHopRun("nft", "-f", hyHopFile); err2 != nil {
			logger.Warning("hyhop: applying rules failed: ", err2)
		}
	}
}
