package sub

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Hysteria2 port hopping (inbound phase 1.9).
//
// The operator's range lives in the inbound's Settings JSON as
// "hopPorts": "20000:20100" plus "hopInterval": 30 (seconds) — Settings
// is where Hysteria's sibling fields (version, clients) already live, so
// no new columns. Delivery expressions:
//   - share link:  mport=20000:20100 (the URI scheme has no interval key)
//   - Clash:       ports: "20000:20100", hop-interval: 30
//   - sing-box:    server_ports: ["20000:20100"], hop_interval: "30s"
//   - Xray JSON:   finalmask.quicParams.udpHop {ports: "20000-20100", interval: 30}
//
// Server side: Xray's hysteria inbound does NOT listen on the hop range
// (its quicParams.udpHop is a client-side expression), so the panel
// manages an nftables REDIRECT of the range to the listen port — see
// web/service/hysteria_hop.go.

type hopRange struct {
	Start    int
	End      int
	Interval int // seconds, 0 = client default
}

func (h hopRange) colon() string  { return strconv.Itoa(h.Start) + ":" + strconv.Itoa(h.End) }
func (h hopRange) hyphen() string { return strconv.Itoa(h.Start) + "-" + strconv.Itoa(h.End) }

// parseHopPorts validates a "start:end" range.
func parseHopPorts(s string) (int, int, bool) {
	parts := strings.Split(strings.TrimSpace(s), ":")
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

// inboundHop reads the hop configuration from an inbound's Settings JSON.
// ok=false means "no hopping" — every delivery output must then be
// exactly the pre-1.9 output.
func inboundHop(inbound *model.Inbound) (hopRange, bool) {
	if inbound == nil || !model.IsHysteria(inbound.Protocol) {
		return hopRange{}, false
	}
	var settings map[string]any
	if err := json.Unmarshal([]byte(inbound.Settings), &settings); err != nil {
		return hopRange{}, false
	}
	raw, _ := settings["hopPorts"].(string)
	start, end, ok := parseHopPorts(raw)
	if !ok {
		return hopRange{}, false
	}
	h := hopRange{Start: start, End: end}
	if iv, ok := settings["hopInterval"].(float64); ok && iv > 0 {
		h.Interval = int(iv)
	}
	return h, true
}
