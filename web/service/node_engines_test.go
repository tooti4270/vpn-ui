package service

// Auxiliary engines on nodes (fix section 3), panel side: the
// capability gate, the per-node renders and the daemon counter fold.

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// seedAuxNode seeds a node and stamps its status cache (agent version
// + carried engines) the way one reconcile poll would.
func seedAuxNode(t *testing.T, name, version, engines string) *model.Node {
	t.Helper()
	node := seedNode(t, name)
	if err := database.GetDB().Model(model.Node{}).Where("id = ?", node.Id).
		Updates(map[string]any{"version": version, "engines": engines}).Error; err != nil {
		t.Fatalf("stamp node status: %v", err)
	}
	node.Version, node.Engines = version, engines
	return node
}

func seedAuxInbound(t *testing.T, ib *model.Inbound, nodeId int) *model.Inbound {
	t.Helper()
	ib.Id = 0
	ib.UserId = 1
	ib.NodeId = nodeId
	if err := database.GetDB().Create(ib).Error; err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	if err := database.GetDB().Create(&model.InboundTarget{InboundId: ib.Id, NodeId: nodeId, SortOrder: 0}).Error; err != nil {
		t.Fatalf("create target: %v", err)
	}
	return ib
}

func TestAgentVersionAtLeast(t *testing.T) {
	for _, tc := range []struct {
		v, want string
		ok      bool
	}{
		{"1.2.0", "1.2.0", true},
		{"1.2.1", "1.2.0", true},
		{"1.10.0", "1.2.0", true},
		{"2.0.0", "1.2.0", true},
		{"1.1.0", "1.2.0", false},
		{"1.1.9", "1.2.0", false},
		{"", "1.2.0", false},
		{"garbage", "1.2.0", false},
	} {
		if got := agentVersionAtLeast(tc.v, tc.want); got != tc.ok {
			t.Errorf("agentVersionAtLeast(%q, %q) = %v, want %v", tc.v, tc.want, got, tc.ok)
		}
	}
}

func TestAuxCapabilityGate(t *testing.T) {
	newInboundDB(t)
	old := seedAuxNode(t, "old-agent", "1.1.0", "")
	noEngine := seedAuxNode(t, "no-engine", "1.2.0", "mieru")
	capable := seedAuxNode(t, "capable", "1.2.0", "singbox,mieru,trusttunnel")
	unseen := seedAuxNode(t, "unseen", "", "")

	st := shadowtlsInbound()
	// An old agent is refused with the remedy named.
	err := validateSidecarInbound(st, []int{old.Id})
	if err == nil || !strings.Contains(err.Error(), "update the node agent") {
		t.Errorf("old agent: err = %v", err)
	}
	// A current agent without the engine binary is refused likewise.
	err = validateSidecarInbound(st, []int{noEngine.Id})
	if err == nil || !strings.Contains(err.Error(), "does not carry the singbox engine") {
		t.Errorf("missing engine: err = %v", err)
	}
	// A node that never checked in reports no version: refused.
	err = validateSidecarInbound(st, []int{unseen.Id})
	if err == nil || !strings.Contains(err.Error(), "has not reported an agent version") {
		t.Errorf("unseen node: err = %v", err)
	}
	// The capable node passes, alone and mixed with the local target.
	if err := validateSidecarInbound(st, []int{capable.Id}); err != nil {
		t.Errorf("capable node: err = %v", err)
	}
	if err := validateSidecarInbound(st, []int{0, capable.Id}); err != nil {
		t.Errorf("local + capable node: err = %v", err)
	}
	// The gate is per-engine: the mieru-only node takes a mieru
	// inbound but not a trusttunnel one.
	if err := validateSidecarInbound(mieruInbound("tcp"), []int{noEngine.Id}); err != nil {
		t.Errorf("mieru on mieru node: err = %v", err)
	}
	if err := validateSidecarInbound(trusttunnelInbound("tt.example.com"), []int{noEngine.Id}); err == nil {
		t.Error("trusttunnel on a node without the endpoint was accepted")
	}
	// A target that does not exist is an error, never a silent pass.
	if err := validateSidecarInbound(st, []int{9999}); err == nil {
		t.Error("nonexistent target node accepted")
	}
}

func TestNodeEnginesDocRenders(t *testing.T) {
	t.Setenv("VPNUI_BIN_FOLDER", t.TempDir())
	newInboundDB(t)
	node := seedAuxNode(t, "engines", "1.2.0", "singbox,mieru,trusttunnel")
	st := seedAuxInbound(t, shadowtlsInbound(), node.Id)
	mi := seedAuxInbound(t, mieruInbound("tcp"), node.Id)
	tt := seedAuxInbound(t, trusttunnelInbound("tt.example.com"), node.Id)
	// A local-only aux inbound must NOT leak into the node's document.
	seedAuxInbound(t, snellInbound(), 0)

	svc := &NodeService{}
	doc, err := svc.GetNodeEnginesDoc(node)
	if err != nil {
		t.Fatalf("GetNodeEnginesDoc: %v", err)
	}
	if doc.Singbox == nil || len(doc.Singbox.Config) == 0 {
		t.Fatal("singbox document missing")
	}
	var cfg struct {
		Inbounds []struct {
			Tag string `json:"tag"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(doc.Singbox.Config, &cfg); err != nil {
		t.Fatalf("singbox config does not parse: %v", err)
	}
	// The shadowtls inbound renders as itself plus its shadowsocks
	// detour entry — and nothing else (the local snell stays home).
	tags := map[string]bool{}
	for _, e := range cfg.Inbounds {
		tags[e.Tag] = true
	}
	if len(cfg.Inbounds) != 2 || !tags[st.Tag] || !tags[st.Tag+"-ss"] {
		t.Fatalf("singbox inbounds = %+v, want %s and its detour", cfg.Inbounds, st.Tag)
	}
	if len(doc.Mieru.Inbounds) != 1 || doc.Mieru.Inbounds[0].Id != mi.Id {
		t.Fatalf("mieru document = %+v", doc.Mieru)
	}
	if !strings.Contains(string(doc.Mieru.Inbounds[0].Config), "alice@example.com") {
		t.Error("mieru config does not carry the enabled user")
	}
	if len(doc.TrustTunnel.Inbounds) != 1 || doc.TrustTunnel.Inbounds[0].Id != tt.Id {
		t.Fatalf("trusttunnel document = %+v", doc.TrustTunnel)
	}
	ttEntry := doc.TrustTunnel.Inbounds[0]
	vpn := ttEntry.Files["vpn.toml"]
	if vpn == "" || !strings.Contains(vpn, "credentials.toml") {
		t.Fatalf("vpn.toml missing or not basename-referenced:\n%s", vpn)
	}
	if strings.Contains(vpn, "trusttunnel/inbound-") {
		t.Errorf("vpn.toml leaks the panel's absolute workdir:\n%s", vpn)
	}
	if ttEntry.Files["cert.pem"] == "" || ttEntry.Files["key.pem"] == "" {
		t.Error("the endpoint cert pair did not ride the document")
	}
	if ttEntry.Files["credentials.toml"] == "" || ttEntry.Files["hosts.toml"] == "" {
		t.Error("trusttunnel TOML set incomplete")
	}
}

func TestNodeEnginesDocOverLimitIsEmpty(t *testing.T) {
	newInboundDB(t)
	node := seedAuxNode(t, "capped", "1.2.0", "singbox")
	seedAuxInbound(t, shadowtlsInbound(), node.Id)
	// Cross the node's data limit: the engines document must go empty
	// exactly like its Xray render does.
	if err := database.GetDB().Model(model.Node{}).Where("id = ?", node.Id).
		Updates(map[string]any{"data_limit": 100, "used_traffic": 100}).Error; err != nil {
		t.Fatal(err)
	}
	raw, err := (&NodeService{}).loadNodeRaw(node.Id)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := (&NodeService{}).GetNodeEnginesDoc(raw)
	if err != nil {
		t.Fatalf("GetNodeEnginesDoc: %v", err)
	}
	if doc.Singbox != nil {
		t.Error("over-limit node still renders sing-box inbounds")
	}
	if len(doc.Mieru.Inbounds) != 0 || len(doc.TrustTunnel.Inbounds) != 0 {
		t.Error("over-limit node still renders daemon inbounds")
	}
}

func TestFoldNodeDaemonCounters(t *testing.T) {
	newInboundDB(t)
	node := seedAuxNode(t, "fold", "1.2.0", "mieru,trusttunnel")
	mi := seedAuxInbound(t, mieruInbound("tcp"), node.Id)
	svc := &NodeService{}

	counters := []AgentDaemonCounter{
		{Engine: engineMieru, InboundId: mi.Id, Email: "alice@example.com", Up: 100, Down: 300},
		{Engine: engineMieru, InboundId: mi.Id, Email: "ghost@example.com", Up: 999, Down: 999},
	}
	// First fold: the full cumulative value (the daemon is
	// panel-managed from birth); the unknown account is ignored.
	recs := svc.foldNodeDaemonCounters(node, counters)
	if len(recs) != 1 || recs[0].Email != "alice@example.com" || recs[0].Up != 100 || recs[0].Down != 300 {
		t.Fatalf("first fold = %+v", recs)
	}
	// Second fold of the same counters: nothing new.
	if recs := svc.foldNodeDaemonCounters(node, counters); len(recs) != 0 {
		t.Fatalf("second fold re-billed: %+v", recs)
	}
	// Growth folds as the delta only.
	counters[0].Up, counters[0].Down = 150, 700
	recs = svc.foldNodeDaemonCounters(node, counters)
	if len(recs) != 1 || recs[0].Up != 50 || recs[0].Down != 400 {
		t.Fatalf("delta fold = %+v", recs)
	}
	// The local (node 0) baselines are a separate world: a node-0 row
	// for the same inbound/user must not move this node's fold.
	if err := database.GetDB().Create(&model.MieruTrafficState{
		NodeId: 0, InboundId: mi.Id, Email: "alice@example.com", Up: 150, Down: 700,
	}).Error; err != nil {
		t.Fatal(err)
	}
	counters[0].Up = 200
	if recs := svc.foldNodeDaemonCounters(node, counters); len(recs) != 1 || recs[0].Up != 50 {
		t.Fatalf("node fold moved by a node-0 baseline: %+v", recs)
	}
}

func TestDaemonTrafficStateUniqueIndexIsPerNode(t *testing.T) {
	newInboundDB(t)
	db := database.GetDB()
	// The same (inbound, user) on two different servers is two
	// baselines, not a conflict — the widened unique index of fix
	// section 3 (migrateDaemonTrafficStateNodes).
	for _, nodeId := range []int{0, 3} {
		if err := db.Create(&model.MieruTrafficState{NodeId: nodeId, InboundId: 9, Email: "a@x", Up: 1}).Error; err != nil {
			t.Fatalf("mieru state node %d: %v", nodeId, err)
		}
		if err := db.Create(&model.TrustTunnelTrafficState{NodeId: nodeId, InboundId: 9, Email: "a@x", Up: 1}).Error; err != nil {
			t.Fatalf("trusttunnel state node %d: %v", nodeId, err)
		}
	}
	// But the same (node, inbound, user) twice still conflicts.
	if err := db.Create(&model.MieruTrafficState{NodeId: 3, InboundId: 9, Email: "a@x"}).Error; err == nil {
		t.Error("duplicate (node, inbound, user) mieru baseline accepted")
	}
	if err := db.Create(&model.TrustTunnelTrafficState{NodeId: 0, InboundId: 9, Email: "a@x"}).Error; err == nil {
		t.Error("duplicate (node, inbound, user) trusttunnel baseline accepted")
	}
}

func TestNodeAuxLimitsDocument(t *testing.T) {
	newInboundDB(t)
	node := seedAuxNode(t, "limits", "1.2.0", "singbox")
	st := shadowtlsInbound()
	// Cap every account at 1 IP and shape the inbound at 1000 KB/s.
	st.IPLimit = 1
	st.SpeedLimitEnable = true
	st.SpeedLimitDown = 1000
	seedAuxInbound(t, st, node.Id)

	doc, err := (&NodeService{}).NodeAuxLimitsDocument(node)
	if err != nil {
		t.Fatalf("NodeAuxLimitsDocument: %v", err)
	}
	if len(doc.IPCaps) != 1 || doc.IPCaps[0].Caps["alice@example.com"].Limit != 1 {
		t.Fatalf("ip caps = %+v", doc.IPCaps)
	}
	found := false
	for _, tg := range doc.IPCaps[0].ConnTags {
		if tg == st.Tag+"-ss" {
			found = true
		}
	}
	if !found {
		t.Errorf("conn tags = %v, want the shadowtls detour tag too", doc.IPCaps[0].ConnTags)
	}
	if len(doc.Shapes) != 1 || doc.Shapes[0].Port != st.Port || doc.Shapes[0].DownBps != 1000*1024 {
		t.Fatalf("shapes = %+v", doc.Shapes)
	}
}
