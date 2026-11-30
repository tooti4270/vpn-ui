package service

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Node tests (node-plan.md phase 1, panel side). The DB bootstrap is the
// package's usual one (newInboundDB): a fresh sqlite file per test, with the
// package-global Xray process stubbed so config renders run their DB half.

func seedNode(t *testing.T, name string) *model.Node {
	t.Helper()
	node := &model.Node{Name: name, Host: "203.0.113.10", AgentPort: 23871, Token: "plain-token-" + name, CertFP: "AA:BB", Enable: true}
	svc := &NodeService{}
	if err := svc.AddNode(node); err != nil {
		t.Fatalf("AddNode: %v", err)
	}
	return node
}

func seedNodeInbound(t *testing.T, tag string, port, nodeId int, email string) *model.Inbound {
	t.Helper()
	settings, err := json.Marshal(map[string]any{"clients": []map[string]any{
		{"id": "3fa85f64-5717-4562-b3fc-2c963f66afa6", "email": email, "enable": true},
	}})
	if err != nil {
		t.Fatalf("marshal settings: %v", err)
	}
	inbound := &model.Inbound{
		UserId: 1, Tag: tag, Port: port, Protocol: model.VLESS, Enable: true,
		Settings: string(settings), NodeId: nodeId,
	}
	if err := database.GetDB().Create(inbound).Error; err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	return inbound
}

func TestNodeTokenEncryptDecryptRoundTrip(t *testing.T) {
	newInboundDB(t)
	svc := &NodeService{}

	enc, err := svc.encryptToken("s3cret-node-token")
	if err != nil {
		t.Fatalf("encryptToken: %v", err)
	}
	if enc == "" || enc == "s3cret-node-token" {
		t.Fatalf("ciphertext must differ from the plain token, got %q", enc)
	}
	dec, err := svc.decryptToken(enc)
	if err != nil {
		t.Fatalf("decryptToken: %v", err)
	}
	if dec != "s3cret-node-token" {
		t.Fatalf("round trip = %q, want the plain token", dec)
	}
	// A tampered ciphertext must fail, not decrypt to garbage.
	if _, err := svc.decryptToken(enc[:len(enc)-2] + "xx"); err == nil {
		t.Fatal("tampered ciphertext decrypted without error")
	}
}

func TestNodeAddStoresEncryptedAndUpdateKeepsToken(t *testing.T) {
	newInboundDB(t)
	svc := &NodeService{}
	node := seedNode(t, "turkey")

	raw, err := svc.loadNodeRaw(node.Id)
	if err != nil {
		t.Fatalf("loadNodeRaw: %v", err)
	}
	if raw.Token == "plain-token-turkey" {
		t.Fatal("the token was stored in plain text")
	}
	if dec, err := svc.decryptToken(raw.Token); err != nil || dec != "plain-token-turkey" {
		t.Fatalf("stored token decrypts to %q (%v)", dec, err)
	}
	// The public getter must never hand the stored value out.
	pub, err := svc.GetNode(node.Id)
	if err != nil {
		t.Fatalf("GetNode: %v", err)
	}
	if pub.Token != "" {
		t.Fatalf("GetNode leaked the token field: %q", pub.Token)
	}

	// An edit posting an empty token (the form's normal state) keeps the
	// stored one; the status cache survives the edit too.
	raw.LastSeen, raw.CoreUp = 12345, true
	if err := database.GetDB().Save(raw).Error; err != nil {
		t.Fatalf("seed status: %v", err)
	}
	edit := &model.Node{Id: node.Id, Name: "turkey-2", Host: "203.0.113.11", AgentPort: 23871, Enable: true}
	if err := svc.UpdateNode(edit); err != nil {
		t.Fatalf("UpdateNode: %v", err)
	}
	after, err := svc.loadNodeRaw(node.Id)
	if err != nil {
		t.Fatalf("loadNodeRaw after update: %v", err)
	}
	if dec, _ := svc.decryptToken(after.Token); dec != "plain-token-turkey" {
		t.Fatalf("empty-token update changed the stored token (decrypts to %q)", dec)
	}
	if after.LastSeen != 12345 || !after.CoreUp {
		t.Fatalf("update reset the status cache: lastSeen=%d coreUp=%v", after.LastSeen, after.CoreUp)
	}
}

func TestNodeConfigRenderIncludesOnlyThatNodesInbounds(t *testing.T) {
	newInboundDB(t)
	svc := &NodeService{}
	nodeA := seedNode(t, "a")
	nodeB := seedNode(t, "b")
	seedNodeInbound(t, "inbound-47101", 47101, 0, "local@example.com")
	seedNodeInbound(t, "inbound-47102", 47102, nodeA.Id, "a@example.com")
	seedNodeInbound(t, "inbound-47103", 47103, nodeB.Id, "b@example.com")

	nodeCfg, err := svc.GetNodeXrayConfig(nodeA)
	if err != nil {
		t.Fatalf("GetNodeXrayConfig: %v", err)
	}
	var nodeTags []string
	for _, ic := range nodeCfg.InboundConfigs {
		nodeTags = append(nodeTags, ic.Tag)
	}
	contains := func(tags []string, tag string) bool {
		for _, tg := range tags {
			if tg == tag {
				return true
			}
		}
		return false
	}
	if !contains(nodeTags, "inbound-47102") {
		t.Fatalf("node render is missing its own inbound, tags: %v", nodeTags)
	}
	if contains(nodeTags, "inbound-47101") || contains(nodeTags, "inbound-47103") {
		t.Fatalf("node render leaked another server's inbound, tags: %v", nodeTags)
	}

	// The local render must exclude BOTH nodes' inbounds: the panel's own
	// core must never try to run them.
	var xs XrayService
	localCfg, err := xs.GetXrayConfig()
	if err != nil {
		t.Fatalf("GetXrayConfig: %v", err)
	}
	var localTags []string
	for _, ic := range localCfg.InboundConfigs {
		localTags = append(localTags, ic.Tag)
	}
	if !contains(localTags, "inbound-47101") {
		t.Fatalf("local render is missing the local inbound, tags: %v", localTags)
	}
	if contains(localTags, "inbound-47102") || contains(localTags, "inbound-47103") {
		t.Fatalf("local render leaked a node inbound, tags: %v", localTags)
	}
}

func TestDelNodeRefusedWhileInboundAssigned(t *testing.T) {
	newInboundDB(t)
	svc := &NodeService{}
	node := seedNode(t, "busy")
	inbound := seedNodeInbound(t, "inbound-47111", 47111, node.Id, "x@example.com")

	if err := svc.DelNode(node.Id); err == nil {
		t.Fatal("DelNode succeeded while an inbound is still assigned to the node")
	}
	if err := database.GetDB().Delete(model.Inbound{}, inbound.Id).Error; err != nil {
		t.Fatalf("delete inbound: %v", err)
	}
	if err := svc.DelNode(node.Id); err != nil {
		t.Fatalf("DelNode after moving the inbound away: %v", err)
	}
}

// The per-node email -> inbound map the traffic job stamps node counters
// with: an email on exactly one of the node's inbounds maps to it, an email
// on two of them maps to 0 (ambiguous, like stampSourceInbound's unknown),
// and other nodes' inbounds never appear.
func TestNodeEmailInboundMap(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "test.db")); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	svc := &NodeService{}
	nodeA := seedNode(t, "map-a")
	nodeB := seedNode(t, "map-b")
	one := seedNodeInbound(t, "inbound-47121", 47121, nodeA.Id, "solo@example.com")
	seedNodeInbound(t, "inbound-47122", 47122, nodeA.Id, "duo@example.com")
	seedNodeInbound(t, "inbound-47123", 47123, nodeA.Id, "duo@example.com")
	seedNodeInbound(t, "inbound-47124", 47124, nodeB.Id, "solo@example.com")

	m := svc.NodeEmailInboundMap(nodeA.Id)
	if got := m[AccountKeyOf("solo@example.com")]; got != one.Id {
		t.Fatalf("solo email mapped to %d, want inbound %d", got, one.Id)
	}
	if got := m[AccountKeyOf("duo@example.com")]; got != 0 {
		t.Fatalf("ambiguous email mapped to %d, want 0 (unknown)", got)
	}
}
