package sub

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	yaml "github.com/goccy/go-yaml"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Multi-node delivery (inbound phase 2.1): with no hosts, link
// generation fans out one entry set per target with that target's
// address; with hosts, hosts win and targets do not multiply entries.
// Single-target inbounds stay byte-identical.

func targetTestNode(t *testing.T, name, host string) *model.Node {
	t.Helper()
	node := &model.Node{Name: name, Host: host, AgentPort: 23871, Enable: true}
	if err := database.GetDB().Create(node).Error; err != nil {
		t.Fatalf("create node: %v", err)
	}
	return node
}

func addTarget(t *testing.T, inboundId, nodeId, sortOrder int) {
	t.Helper()
	row := &model.InboundTarget{InboundId: inboundId, NodeId: nodeId, SortOrder: sortOrder}
	if err := database.GetDB().Create(row).Error; err != nil {
		t.Fatalf("create target: %v", err)
	}
}

// targetTestInbound mirrors hostTestInbound, plus two nodes and the
// inbound's target rows for the given set.
func targetTestInbound(t *testing.T, targets []int) (*model.Inbound, *model.Node, *model.Node) {
	t.Helper()
	if err := database.InitDB(filepath.Join(t.TempDir(), "targets.db")); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	nodeA := targetTestNode(t, "NodeA", "node-a.example")
	nodeB := targetTestNode(t, "NodeB", "node-b.example")
	ib := &model.Inbound{
		Remark:         "IB",
		Enable:         true,
		Port:           8443,
		Protocol:       model.VLESS,
		Tag:            "inbound-8443",
		Settings:       `{"clients":[{"id":"` + hostTestUUID + `","email":"` + hostTestEmail + `","enable":true,"subId":"sub1"}]}`,
		StreamSettings: hostTestStream,
	}
	if err := database.GetDB().Create(ib).Error; err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	for i, nodeId := range targets {
		resolved := nodeId
		switch nodeId {
		case -1:
			resolved = nodeA.Id
		case -2:
			resolved = nodeB.Id
		}
		addTarget(t, ib.Id, resolved, i)
	}
	t.Cleanup(func() {
		database.GetDB().Where("inbound_id = ?", ib.Id).Delete(&model.InboundTarget{})
		database.GetDB().Where("inbound_id = ?", ib.Id).Delete(&model.InboundHost{})
		database.GetDB().Delete(&model.Inbound{}, ib.Id)
	})
	return ib, nodeA, nodeB
}

// -1/-2 in the target list stand for nodeA/nodeB (ids only exist after
// the DB is seeded).
func TestMultiTargetDeliveryFanOut(t *testing.T) {
	ib, _, _ := targetTestInbound(t, []int{0, -1, -2})
	got := hostTestService().getLinks(ib, hostTestEmail)
	links := strings.Split(got, "\n")
	if len(links) != 3 {
		t.Fatalf("fan-out produced %d links, want 3:\n%s", len(links), got)
	}
	if !strings.Contains(links[0], "@panel.example:8443") || !strings.HasSuffix(links[0], "#IB-u@test") {
		t.Errorf("local entry wrong (address or plain remark): %q", links[0])
	}
	if !strings.Contains(links[1], "@node-a.example:8443") || !strings.Contains(links[1], "NodeA") {
		t.Errorf("node A entry wrong (address or name suffix): %q", links[1])
	}
	if !strings.Contains(links[2], "@node-b.example:8443") || !strings.Contains(links[2], "NodeB") {
		t.Errorf("node B entry wrong (address or name suffix): %q", links[2])
	}
}

// Hosts win: with an enabled host, delivery is exactly the host fan-out
// — one entry, the host's address — and the targets add nothing.
func TestMultiTargetHostsWinNoMultiplication(t *testing.T) {
	ib, _, _ := targetTestInbound(t, []int{0, -1, -2})
	addHost(t, &model.InboundHost{
		InboundId: ib.Id, Remark: "CDN", Address: "cdn.example", Port: 443,
		Security: "inherit", Enable: true, Kind: "standard",
	})
	s := hostTestService()
	got := s.getLinks(ib, hostTestEmail)
	links := strings.Split(got, "\n")
	if len(links) != 1 {
		t.Fatalf("hosts present: got %d links, want exactly the 1 host entry:\n%s", len(links), got)
	}
	if !strings.Contains(links[0], "@cdn.example:443") {
		t.Errorf("host entry lost its address: %q", links[0])
	}
	if strings.Contains(got, "node-a.example") || strings.Contains(got, "node-b.example") {
		t.Errorf("targets multiplied a hosted inbound: %q", got)
	}
	if want := s.getLink(ib, hostTestEmail); got != want {
		t.Errorf("hosted multi-target delivery differs from plain getLink:\n got=%q\nwant=%q", got, want)
	}
}

// The structured formats' fan-out helper: copies per target with the
// target's NodeId and name-suffixed remark; the inbound itself when
// hosts exist.
func TestFanOutTargetsCopies(t *testing.T) {
	ib, nodeA, nodeB := targetTestInbound(t, []int{0, -1, -2})
	s := hostTestService()
	copies := s.fanOutTargets(ib)
	if len(copies) != 3 {
		t.Fatalf("fanOutTargets = %d copies, want 3", len(copies))
	}
	if copies[0].NodeId != 0 || copies[1].NodeId != nodeA.Id || copies[2].NodeId != nodeB.Id {
		t.Fatalf("copy NodeIds = %d/%d/%d, want 0/%d/%d",
			copies[0].NodeId, copies[1].NodeId, copies[2].NodeId, nodeA.Id, nodeB.Id)
	}
	if copies[0].Remark != "IB" || !strings.Contains(copies[1].Remark, "NodeA") || !strings.Contains(copies[2].Remark, "NodeB") {
		t.Fatalf("copy remarks = %q/%q/%q, want IB / *NodeA / *NodeB",
			copies[0].Remark, copies[1].Remark, copies[2].Remark)
	}

	addHost(t, &model.InboundHost{InboundId: ib.Id, Address: "cdn.example", Enable: true, Kind: "standard"})
	if got := s.fanOutTargets(ib); len(got) != 1 || got[0] != ib {
		t.Fatalf("hosts present: fanOutTargets = %v, want the inbound itself only", got)
	}
}

// The structured formats fan out per target in their FULL bodies, not
// just in the fanOutTargets helper: a nodes-only multi-target inbound
// (no local target, no hosts — the Stage-B E2E shape) must yield one
// vless entry per node in the Xray-JSON, Clash and sing-box documents,
// each addressed at its own node. (The E2E's a7 check reported no
// "vless" in the JSON body and a failed Clash count; the generators do
// fan out — the JSON body carries no vless:// link text to grep for,
// only `"protocol": "vless"` on the proxy outbound nested inside each
// element of a top-level ARRAY of complete client configs, and the
// Clash entries are YAML proxies named with the node-suffixed remark.
// This test counts the entries structurally so neither shape can hide
// them again.)
func TestMultiTargetStructuredFormatsFanOut(t *testing.T) {
	targetTestInbound(t, []int{-1, -2})
	s := hostTestService()

	jout, _, err := NewSubJsonService("", "", "", "", s).GetJson("sub1", "panel.example")
	if err != nil {
		t.Fatalf("GetJson: %v", err)
	}
	var configs []map[string]any
	if err := json.Unmarshal([]byte(jout), &configs); err != nil {
		t.Fatalf("JSON sub is not an array of configs: %v\n%s", err, jout)
	}
	if len(configs) != 2 {
		t.Fatalf("JSON sub: got %d configs, want 2 (one per target)", len(configs))
	}
	jsonAddrs := map[string]bool{}
	for _, cfg := range configs {
		outbounds, _ := cfg["outbounds"].([]any)
		for _, ob := range outbounds {
			o, _ := ob.(map[string]any)
			if o["protocol"] != "vless" {
				continue
			}
			settings, _ := o["settings"].(map[string]any)
			vnext, _ := settings["vnext"].([]any)
			if len(vnext) != 1 {
				t.Fatalf("JSON vless outbound has %d vnext entries: %v", len(vnext), o)
			}
			addr, _ := vnext[0].(map[string]any)["address"].(string)
			jsonAddrs[addr] = true
		}
	}
	if !jsonAddrs["node-a.example"] || !jsonAddrs["node-b.example"] || len(jsonAddrs) != 2 {
		t.Fatalf("JSON sub vless addresses = %v, want node-a.example + node-b.example", jsonAddrs)
	}

	cout, _, err := NewSubClashService(s).GetClash("sub1", "panel.example")
	if err != nil {
		t.Fatalf("GetClash: %v", err)
	}
	var clash struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(cout), &clash); err != nil {
		t.Fatalf("Clash sub does not parse: %v\n%s", err, cout)
	}
	if len(clash.Proxies) != 2 {
		t.Fatalf("Clash sub: got %d proxies, want 2 (one per target):\n%s", len(clash.Proxies), cout)
	}
	clashAddrs := map[string]bool{}
	for _, p := range clash.Proxies {
		if p["type"] != "vless" {
			t.Fatalf("Clash proxy is not vless: %v", p)
		}
		srv, _ := p["server"].(string)
		clashAddrs[srv] = true
	}
	if !clashAddrs["node-a.example"] || !clashAddrs["node-b.example"] || len(clashAddrs) != 2 {
		t.Fatalf("Clash proxy servers = %v, want node-a.example + node-b.example", clashAddrs)
	}

	bout, _, err := NewSubSingboxService(s).GetSingbox("sub1", "panel.example")
	if err != nil {
		t.Fatalf("GetSingbox: %v", err)
	}
	if n := strings.Count(bout, `"vless"`); n != 2 {
		t.Fatalf("sing-box sub: got %d vless outbounds, want 2:\n%s", n, bout)
	}
	if !strings.Contains(bout, "node-a.example") || !strings.Contains(bout, "node-b.example") {
		t.Fatalf("sing-box sub missing a node address:\n%s", bout)
	}
}

// Single-target regression: an inbound whose only target is this server
// produces the exact pre-2.1 golden link through the fan-out path.
func TestSingleTargetGoldenUnchanged(t *testing.T) {
	ib, _, _ := targetTestInbound(t, []int{0})
	got := hostTestService().getLinks(ib, hostTestEmail)
	want := "vless://" + hostTestUUID + "@panel.example:8443?alpn=h2&fp=chrome&host=oldhost.example&path=%2Fold&security=tls&sni=old.example&type=ws#IB-u@test"
	if got != want {
		t.Fatalf("single-target link changed:\n got=%q\nwant=%q", got, want)
	}
}
