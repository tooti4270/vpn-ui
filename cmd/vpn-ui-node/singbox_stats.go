package main

// singbox_stats.go — the sing-box v2ray_api stats client (fix section 3).
//
// This is the agent-side mirror of the panel's own stats client
// (web/service/singbox.go): sing-box's v2ray_api speaks the V2RAY stats
// protocol (v2ray.core.app.stats.command.StatsService), whose messages
// are tiny and hand-encoded in both places. The agent deliberately does
// not import the panel's service package (see main.go), so the codec is
// restated here; the wire format is the contract and is pinned by the
// tests in singbox_stats_test.go against the same fixture shapes the
// panel's tests use.
//
// The traffic discipline mirrors the Xray core's exactly: a fetch reads
// the counters WITHOUT resetting them; the reset is a separate
// query-and-discard the panel sends only after it has folded what the
// fetch returned. If anything between the two machines dies in between,
// the counters are still in sing-box and the next fetch sees them
// again — no byte is lost between fetch and fold.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/xray"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// Loopback surfaces of the node's sing-box, the same ports the panel's
// own render enables on the panel server (web/service/singbox.go —
// SingboxAPIPort / SingboxClashPort). The panel renders the node's
// config with these same values; they are part of the render contract.
const (
	singboxStatsPort = 10085
	singboxClashPort = 10086
)

// rawBytesCodec passes pre-encoded protobuf bytes through gRPC unchanged.
type rawBytesCodec struct{}

func (rawBytesCodec) Marshal(v any) ([]byte, error) {
	b, ok := v.([]byte)
	if !ok {
		return nil, fmt.Errorf("rawBytesCodec: unexpected type %T", v)
	}
	return b, nil
}
func (rawBytesCodec) Unmarshal(data []byte, v any) error {
	p, ok := v.(*[]byte)
	if !ok {
		return fmt.Errorf("rawBytesCodec: unexpected type %T", v)
	}
	*p = append((*p)[:0], data...)
	return nil
}
func (rawBytesCodec) Name() string { return "proto" }

func sbAppendVarint(buf []byte, v uint64) []byte {
	for v >= 0x80 {
		buf = append(buf, byte(v)|0x80)
		v >>= 7
	}
	return append(buf, byte(v))
}

func appendVarintField(buf []byte, num int, v uint64) []byte {
	buf = sbAppendVarint(buf, uint64(num)<<3|0)
	return sbAppendVarint(buf, v)
}
func appendBytesField(buf []byte, num int, b []byte) []byte {
	buf = sbAppendVarint(buf, uint64(num)<<3|2)
	buf = sbAppendVarint(buf, uint64(len(b)))
	return append(buf, b...)
}
func appendStringField(buf []byte, num int, s string) []byte {
	if s == "" {
		return buf
	}
	return appendBytesField(buf, num, []byte(s))
}

// encodeQueryStatsRequest builds a v2ray QueryStatsRequest:
// pattern=1 (deprecated, left empty), reset=2, patterns=3, regexp=4.
func encodeQueryStatsRequest(reset bool) []byte {
	var buf []byte
	if reset {
		buf = appendVarintField(buf, 2, 1)
	}
	buf = appendStringField(buf, 3, ">>>traffic>>>")
	buf = appendVarintField(buf, 4, 1) // regexp
	return buf
}

// parseSingboxStatsResponse decodes a QueryStatsResponse
// (repeated Stat stat = 1; Stat{name=1, value=2}) into name->value.
func parseSingboxStatsResponse(data []byte) (map[string]int64, error) {
	out := map[string]int64{}
	for len(data) > 0 {
		tag, n := consumeVarint(data)
		if n <= 0 {
			return nil, fmt.Errorf("bad varint")
		}
		data = data[n:]
		if tag>>3 != 1 || tag&7 != 2 {
			var err error
			data, err = skipField(data, int(tag&7))
			if err != nil {
				return nil, err
			}
			continue
		}
		l, n := consumeVarint(data)
		if n <= 0 || int(l) > len(data[n:]) {
			return nil, fmt.Errorf("bad stat length")
		}
		stat := data[n : n+int(l)]
		data = data[n+int(l):]
		name, value, err := parseSingboxStat(stat)
		if err != nil {
			return nil, err
		}
		out[name] = value
	}
	return out, nil
}

func parseSingboxStat(data []byte) (string, int64, error) {
	var name string
	var value int64
	for len(data) > 0 {
		tag, n := consumeVarint(data)
		if n <= 0 {
			return "", 0, fmt.Errorf("bad stat varint")
		}
		data = data[n:]
		switch {
		case tag>>3 == 1 && tag&7 == 2:
			l, m := consumeVarint(data)
			if m <= 0 || int(l) > len(data[m:]) {
				return "", 0, fmt.Errorf("bad stat name length")
			}
			name = string(data[m : m+int(l)])
			data = data[m+int(l):]
		case tag>>3 == 2 && tag&7 == 0:
			v, m := consumeVarint(data)
			if m <= 0 {
				return "", 0, fmt.Errorf("bad stat value")
			}
			value = int64(v)
			data = data[m:]
		default:
			var err error
			data, err = skipField(data, int(tag&7))
			if err != nil {
				return "", 0, err
			}
		}
	}
	return name, value, nil
}

func consumeVarint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < len(b) && i < 10; i++ {
		v |= uint64(b[i]&0x7f) << (7 * i)
		if b[i] < 0x80 {
			return v, i + 1
		}
	}
	return 0, -1
}

func skipField(data []byte, wire int) ([]byte, error) {
	switch wire {
	case 0:
		_, n := consumeVarint(data)
		if n <= 0 {
			return nil, fmt.Errorf("bad skip varint")
		}
		return data[n:], nil
	case 2:
		l, n := consumeVarint(data)
		if n <= 0 || int(l) > len(data[n:]) {
			return nil, fmt.Errorf("bad skip length")
		}
		return data[n+int(l):], nil
	case 5:
		if len(data) < 4 {
			return nil, fmt.Errorf("bad skip 32")
		}
		return data[4:], nil
	case 1:
		if len(data) < 8 {
			return nil, fmt.Errorf("bad skip 64")
		}
		return data[8:], nil
	}
	return nil, fmt.Errorf("unsupported wire type %d", wire)
}

// querySingboxStats queries the node's sing-box StatsService once.
// reset=true is query-and-reset, exactly the Xray discipline.
func querySingboxStats(ctx context.Context, reset bool) (map[string]int64, error) {
	addr := fmt.Sprintf("127.0.0.1:%d", singboxStatsPort)
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var resp []byte
	err = conn.Invoke(ctx, "/v2ray.core.app.stats.command.StatsService/QueryStats",
		encodeQueryStatsRequest(reset), &resp, grpc.ForceCodec(rawBytesCodec{}))
	if err != nil {
		return nil, err
	}
	return parseSingboxStatsResponse(resp)
}

// singboxStatsQuery is querySingboxStats behind a variable so tests
// can substitute recorded responses (the panel's mieru/trusttunnel
// runners use the same seam).
var singboxStatsQuery = querySingboxStats

// foldSingboxStats turns raw stat names into traffic records:
// user>>>email>>>traffic>>>uplink/downlink become ClientTraffic (the
// panel stamps the source inbound, exactly as it does for the core's
// records), and inbound>>>tag>>>traffic>>>* become inbound Traffic
// rows for the tags the applied config carries. Pure.
func foldSingboxStats(stats map[string]int64, tags map[string]bool) ([]*xray.Traffic, []*xray.ClientTraffic) {
	clients := map[string]*xray.ClientTraffic{}
	byTag := map[string]*xray.Traffic{}
	for name, v := range stats {
		parts := strings.Split(name, ">>>")
		if len(parts) != 4 || parts[2] != "traffic" {
			continue
		}
		switch parts[0] {
		case "user":
			email := parts[1]
			ct, ok := clients[email]
			if !ok {
				ct = &xray.ClientTraffic{Email: email}
				clients[email] = ct
			}
			if parts[3] == "downlink" {
				ct.Down = v
			} else {
				ct.Up = v
			}
		case "inbound":
			if !tags[parts[1]] {
				continue
			}
			tr, ok := byTag[parts[1]]
			if !ok {
				tr = &xray.Traffic{IsInbound: true, Tag: parts[1]}
				byTag[parts[1]] = tr
			}
			if parts[3] == "downlink" {
				tr.Down = v
			} else {
				tr.Up = v
			}
		}
	}
	out := make([]*xray.ClientTraffic, 0, len(clients))
	for _, ct := range clients {
		out = append(out, ct)
	}
	inb := make([]*xray.Traffic, 0, len(byTag))
	for _, tr := range byTag {
		inb = append(inb, tr)
	}
	return inb, out
}

// appliedSingboxTags reads the applied sing-box config (the file the
// manager last installed) and returns its inbound tag set.
func (m *engineManager) appliedSingboxTags() map[string]bool {
	tags, _ := m.appliedSingboxLayout()
	return tags
}

// appliedSingboxLayout reads the applied sing-box config and returns
// its inbound tag set plus, for inbounds that DETOUR into another
// entry (shadowtls -> its shadowsocks detour), the user names the
// detour entry serves. The detour map exists for the totals synthesis
// in collectSingboxTraffic.
func (m *engineManager) appliedSingboxLayout() (map[string]bool, map[string][]string) {
	raw, err := os.ReadFile(m.singboxConfigPath())
	if err != nil {
		return nil, nil
	}
	var doc struct {
		Inbounds []struct {
			Tag    string `json:"tag"`
			Detour string `json:"detour"`
			Users  []struct {
				Name string `json:"name"`
			} `json:"users"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, nil
	}
	tags := make(map[string]bool, len(doc.Inbounds))
	usersByTag := make(map[string][]string, len(doc.Inbounds))
	for _, in := range doc.Inbounds {
		if in.Tag == "" {
			continue
		}
		tags[in.Tag] = true
		for _, u := range in.Users {
			if u.Name != "" {
				usersByTag[in.Tag] = append(usersByTag[in.Tag], u.Name)
			}
		}
	}
	detourUsers := map[string][]string{}
	for _, in := range doc.Inbounds {
		if in.Tag != "" && in.Detour != "" {
			if users, ok := usersByTag[in.Detour]; ok {
				detourUsers[in.Tag] = users
			}
		}
	}
	return tags, detourUsers
}

// synthesizeDetourTotals adds an inbound total for every detouring
// inbound that has none. Why: a shadowtls connection ROUTES through
// its shadowsocks detour entry, so the stats service attributes the
// connection to the detour's tag — which the render deliberately does
// not register for stats (registering it would double-count) — and
// the shadowtls inbound itself never grows an inbound counter, only
// its users do (the same is true on the panel server; there it never
// mattered, because nothing charges a quota off local inbound
// totals). On a node the panel charges the node's DataLimit from the
// inbound totals, exactly as it does with Xray's, so the shadowed
// inbound's total is synthesized from the counters of the users its
// detour serves — the only accounting the engine offers for it, and
// byte-identical to what the panel displays for the inbound.
func synthesizeDetourTotals(inb []*xray.Traffic, clients []*xray.ClientTraffic, detourUsers map[string][]string) []*xray.Traffic {
	if len(detourUsers) == 0 {
		return inb
	}
	have := make(map[string]bool, len(inb))
	for _, t := range inb {
		have[t.Tag] = true
	}
	byEmail := make(map[string]*xray.ClientTraffic, len(clients))
	for _, c := range clients {
		byEmail[c.Email] = c
	}
	tags := make([]string, 0, len(detourUsers))
	for tag := range detourUsers {
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	for _, tag := range tags {
		if have[tag] {
			continue
		}
		var up, down int64
		for _, email := range detourUsers[tag] {
			if c, ok := byEmail[email]; ok {
				up += c.Up
				down += c.Down
			}
		}
		if up == 0 && down == 0 {
			continue
		}
		inb = append(inb, &xray.Traffic{IsInbound: true, Tag: tag, Up: up, Down: down})
	}
	return inb
}

// collectSingboxTraffic reads the node's sing-box counters (no reset)
// and folds them into traffic records. Empty when sing-box is down.
func (m *engineManager) collectSingboxTraffic(ctx context.Context) ([]*xray.Traffic, []*xray.ClientTraffic, error) {
	if !m.SingboxRunning() {
		return nil, nil, nil
	}
	stats, err := singboxStatsQuery(ctx, false)
	if err != nil {
		return nil, nil, err
	}
	tags, detourUsers := m.appliedSingboxLayout()
	inb, clients := foldSingboxStats(stats, tags)
	inb = synthesizeDetourTotals(inb, clients, detourUsers)
	return inb, clients, nil
}

// resetSingboxTraffic performs the reset half of the two-step
// discipline: query-and-reset, discarding the read (the discard IS
// the reset — the values were already fetched and folded).
func (m *engineManager) resetSingboxTraffic(ctx context.Context) error {
	if !m.SingboxRunning() {
		return nil
	}
	_, err := singboxStatsQuery(ctx, true)
	return err
}
