package service

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// Multi-node inbound targets (phase 2.1): the target relation, its
// backfill, CRUD sync, per-target renders and port checks, and the
// two-node traffic fold. The DB bootstrap is the package's usual one.

func targetRows(t *testing.T, inboundId int) []int {
	t.Helper()
	ids, err := loadInboundTargets(database.GetDB(), inboundId)
	if err != nil {
		t.Fatalf("loadInboundTargets: %v", err)
	}
	return ids
}

func seedTargetInbound(t *testing.T, svc *InboundService, port int, targets []int, email string) *model.Inbound {
	t.Helper()
	settings, err := json.Marshal(map[string]any{"clients": []map[string]any{
		{"id": "3fa85f64-5717-4562-b3fc-2c963f66afa6", "email": email, "enable": true},
	}})
	if err != nil {
		t.Fatalf("marshal settings: %v", err)
	}
	inbound := &model.Inbound{
		UserId: 1, Tag: fmt.Sprintf("inbound-%d", port), Port: port, Protocol: model.VLESS, Enable: true,
		Settings: string(settings), TargetNodeIds: targets,
	}
	out, _, err := svc.AddInbound(inbound)
	if err != nil {
		t.Fatalf("AddInbound(port %d, targets %v): %v", port, targets, err)
	}
	return out
}

// The upgrade path: a pre-2.1 database has inbounds with a NodeId and no
// target rows; the backfill gives each exactly one row from that NodeId,
// and running it again changes nothing.
func TestInboundTargetBackfill(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "test.db")); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	db := database.GetDB()
	node := seedNode(t, "backfill-node")
	local := &model.Inbound{UserId: 1, Tag: "inbound-47201", Port: 47201, Protocol: model.VLESS, Enable: true, Settings: `{"clients":[]}`, NodeId: 0}
	remote := &model.Inbound{UserId: 1, Tag: "inbound-47202", Port: 47202, Protocol: model.VLESS, Enable: true, Settings: `{"clients":[]}`, NodeId: node.Id}
	for _, ib := range []*model.Inbound{local, remote} {
		if err := db.Create(ib).Error; err != nil {
			t.Fatalf("create inbound: %v", err)
		}
	}
	database.MigrateInboundTargetsForTest()
	if got := targetRows(t, local.Id); len(got) != 1 || got[0] != 0 {
		t.Fatalf("local inbound targets = %v, want [0]", got)
	}
	if got := targetRows(t, remote.Id); len(got) != 1 || got[0] != node.Id {
		t.Fatalf("node inbound targets = %v, want [%d]", got, node.Id)
	}
	database.MigrateInboundTargetsForTest()
	if got := targetRows(t, remote.Id); len(got) != 1 {
		t.Fatalf("backfill is not idempotent: targets = %v", got)
	}
}

// Add with two targets writes both rows in posted order and mirrors the
// first onto NodeId; the single-target legacy payload (NodeId only)
// still lands as exactly one row.
func TestAddInboundMultiTargetSync(t *testing.T) {
	svc := newInboundDB(t)
	nodeA := seedNode(t, "sync-a")
	nodeB := seedNode(t, "sync-b")

	multi := seedTargetInbound(t, svc, 47211, []int{nodeB.Id, 0, nodeB.Id}, "multi@example.com")
	if got := targetRows(t, multi.Id); len(got) != 2 || got[0] != nodeB.Id || got[1] != 0 {
		t.Fatalf("targets = %v, want [%d 0] (deduped, order kept)", got, nodeB.Id)
	}
	stored, err := svc.GetInbound(multi.Id)
	if err != nil {
		t.Fatalf("GetInbound: %v", err)
	}
	if stored.NodeId != nodeB.Id {
		t.Fatalf("primary NodeId = %d, want first target %d", stored.NodeId, nodeB.Id)
	}

	legacy := &model.Inbound{
		UserId: 1, Tag: "inbound-47212", Port: 47212, Protocol: model.VLESS, Enable: true,
		Settings: `{"clients":[]}`, NodeId: nodeA.Id,
	}
	if _, _, err := svc.AddInbound(legacy); err != nil {
		t.Fatalf("legacy AddInbound: %v", err)
	}
	if got := targetRows(t, legacy.Id); len(got) != 1 || got[0] != nodeA.Id {
		t.Fatalf("legacy targets = %v, want [%d]", got, nodeA.Id)
	}
}

// An explicit empty target set and an unknown node are both refused with
// a clean error, on add and on update.
func TestInboundTargetValidation(t *testing.T) {
	svc := newInboundDB(t)
	node := seedNode(t, "valid")

	empty := &model.Inbound{UserId: 1, Tag: "inbound-47221", Port: 47221, Protocol: model.VLESS, Enable: true,
		Settings: `{"clients":[]}`, TargetNodeIds: []int{}}
	if _, _, err := svc.AddInbound(empty); err == nil || !strings.Contains(err.Error(), "at least one server") {
		t.Fatalf("empty targets add: err = %v, want the at-least-one-server error", err)
	}
	bogus := &model.Inbound{UserId: 1, Tag: "inbound-47222", Port: 47222, Protocol: model.VLESS, Enable: true,
		Settings: `{"clients":[]}`, TargetNodeIds: []int{9999}}
	if _, _, err := svc.AddInbound(bogus); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("unknown node add: err = %v, want the does-not-exist error", err)
	}

	ok := seedTargetInbound(t, svc, 47223, []int{node.Id}, "ok@example.com")
	stored, err := svc.GetInbound(ok.Id)
	if err != nil {
		t.Fatalf("GetInbound: %v", err)
	}
	edit := *stored
	edit.TargetNodeIds = []int{}
	if _, _, err := svc.UpdateInbound(&edit); err == nil {
		t.Fatal("empty targets update succeeded, want a refusal")
	}
	if got := targetRows(t, ok.Id); len(got) != 1 || got[0] != node.Id {
		t.Fatalf("targets after refused update = %v, want [%d] unchanged", got, node.Id)
	}
}

// Update shrinking the target set rewrites the rows, moves the primary,
// and — the render-level proof of the push union — the dropped node's
// render no longer contains the inbound while the kept node's does. An
// update that omits TargetNodeIds leaves the set untouched.
func TestUpdateInboundTargetsShrinkAndRender(t *testing.T) {
	svc := newInboundDB(t)
	nodeSvc := &NodeService{}
	nodeA := seedNode(t, "keep")
	nodeB := seedNode(t, "drop")
	inbound := seedTargetInbound(t, svc, 47231, []int{nodeA.Id, nodeB.Id}, "shrink@example.com")

	renderHas := func(node *model.Node) bool {
		cfg, err := nodeSvc.GetNodeXrayConfig(node)
		if err != nil {
			t.Fatalf("GetNodeXrayConfig(%s): %v", node.Name, err)
		}
		for _, ic := range cfg.InboundConfigs {
			if ic.Tag == inbound.Tag {
				return true
			}
		}
		return false
	}
	if !renderHas(nodeA) || !renderHas(nodeB) {
		t.Fatal("both node renders should contain the two-target inbound")
	}

	stored, err := svc.GetInbound(inbound.Id)
	if err != nil {
		t.Fatalf("GetInbound: %v", err)
	}
	edit := *stored
	edit.TargetNodeIds = []int{nodeA.Id}
	if _, _, err := svc.UpdateInbound(&edit); err != nil {
		t.Fatalf("UpdateInbound shrink: %v", err)
	}
	if got := targetRows(t, inbound.Id); len(got) != 1 || got[0] != nodeA.Id {
		t.Fatalf("targets after shrink = %v, want [%d]", got, nodeA.Id)
	}
	if renderHas(nodeB) {
		t.Fatal("dropped node's render still contains the inbound")
	}
	if !renderHas(nodeA) {
		t.Fatal("kept node's render lost the inbound")
	}

	// Omitted field = unchanged (partial-update safety).
	stored, err = svc.GetInbound(inbound.Id)
	if err != nil {
		t.Fatalf("GetInbound: %v", err)
	}
	edit2 := *stored
	edit2.TargetNodeIds = nil
	edit2.Remark = "renamed"
	if _, _, err := svc.UpdateInbound(&edit2); err != nil {
		t.Fatalf("UpdateInbound partial: %v", err)
	}
	if got := targetRows(t, inbound.Id); len(got) != 1 || got[0] != nodeA.Id {
		t.Fatalf("targets after partial update = %v, want [%d] unchanged", got, nodeA.Id)
	}
}

// Port conflicts are per target server: the same port is a conflict on
// a shared target and free on a disjoint one.
func TestMultiTargetPortConflictOnSecondTarget(t *testing.T) {
	svc := newInboundDB(t)
	nodeA := seedNode(t, "port-a")
	nodeB := seedNode(t, "port-b")
	seedTargetInbound(t, svc, 47241, []int{nodeA.Id}, "first@example.com")

	clash := &model.Inbound{UserId: 1, Tag: "inbound-47241-clash", Port: 47241, Protocol: model.VLESS, Enable: true,
		Settings: `{"clients":[]}`, TargetNodeIds: []int{nodeB.Id, nodeA.Id}}
	if _, _, err := svc.AddInbound(clash); err == nil {
		t.Fatal("add with a port clash on the second target succeeded")
	}
	free := &model.Inbound{UserId: 1, Tag: "inbound-47241-free", Port: 47241, Protocol: model.VLESS, Enable: true,
		Settings: `{"clients":[]}`, TargetNodeIds: []int{nodeB.Id}}
	if _, _, err := svc.AddInbound(free); err != nil {
		t.Fatalf("add with the same port on a disjoint target: %v", err)
	}
}

// Deleting an inbound removes its target rows; a clone (a fresh add
// carrying the source's target set, which is what the panel's clone
// posts) keeps its own independent rows.
func TestDeleteInboundRemovesTargetsAndCloneIsIndependent(t *testing.T) {
	svc := newInboundDB(t)
	node := seedNode(t, "del")
	src := seedTargetInbound(t, svc, 47251, []int{0, node.Id}, "src@example.com")
	clone := seedTargetInbound(t, svc, 47252, []int{0, node.Id}, "clone@example.com")

	if _, err := svc.DelInbound(src.Id); err != nil {
		t.Fatalf("DelInbound: %v", err)
	}
	if got := targetRows(t, src.Id); len(got) != 0 {
		t.Fatalf("targets after delete = %v, want none", got)
	}
	if got := targetRows(t, clone.Id); len(got) != 2 {
		t.Fatalf("clone targets after source delete = %v, want its own 2 rows", got)
	}
}

// --- The two-node traffic fold -------------------------------------------
//
// fakeAgent is an httptest TLS server speaking just enough of the agent
// API for ReconcileNodes / ConfirmNodeTraffic: status, one canned
// traffic reply, and empty 200s for apply/reset/speedlimits. The node's
// CertFP is pinned to the test server's certificate, exactly as
// enrolment would pin a real agent's.

type fakeAgent struct {
	server  *httptest.Server
	traffic *AgentTraffic
}

func startFakeAgent(t *testing.T, traffic *AgentTraffic) *fakeAgent {
	t.Helper()
	fa := &fakeAgent{traffic: traffic}
	mux := http.NewServeMux()
	mux.HandleFunc("/node/v1/status", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(AgentStatus{Version: "fake", CoreUp: true})
	})
	mux.HandleFunc("/node/v1/traffic", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(fa.traffic)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"applied": true, "hash": "fake"})
	})
	fa.server = httptest.NewTLSServer(mux)
	t.Cleanup(fa.server.Close)
	return fa
}

func (fa *fakeAgent) enroll(t *testing.T, name string, multiplier int) *model.Node {
	t.Helper()
	cert := fa.server.Certificate()
	sum := sha256.Sum256(cert.Raw)
	u, err := url.Parse(fa.server.URL)
	if err != nil {
		t.Fatalf("parse agent URL: %v", err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("agent port: %v", err)
	}
	node := &model.Node{
		Name: name, Host: u.Hostname(), AgentPort: port, Token: "plain-token-" + name,
		CertFP: hex.EncodeToString(sum[:]), Enable: true, Multiplier: multiplier,
	}
	svc := &NodeService{}
	if err := svc.AddNode(node); err != nil {
		t.Fatalf("AddNode(%s): %v", name, err)
	}
	return node
}

// Two nodes serve ONE inbound (coefficient 1.8). Each node's report is
// fetched, scaled by THAT node's multiplier, stamped with the inbound,
// and folded into the single client_traffics row: the total is the sum
// of the two independently weighted portions, the coefficient applied
// per record (same inbound, so the same 1.8 on both portions), and each
// node's UsedTraffic grows only by its OWN raw bytes.
func TestTwoNodeTrafficFold(t *testing.T) {
	svc := newInboundDB(t)
	nodeSvc := &NodeService{}

	// Node A (multiplier 2) reports 100 up / 300 down for the account;
	// node B (multiplier 3) reports 10 up / 30 down.
	email := "fold@example.com"
	agentA := startFakeAgent(t, &AgentTraffic{
		InboundTraffics: []*xray.Traffic{{IsInbound: true, Tag: "inbound-47261", Up: 100, Down: 300}},
		ClientTraffics:  []*xray.ClientTraffic{{Email: email, Up: 100, Down: 300}},
	})
	agentB := startFakeAgent(t, &AgentTraffic{
		InboundTraffics: []*xray.Traffic{{IsInbound: true, Tag: "inbound-47261", Up: 10, Down: 30}},
		ClientTraffics:  []*xray.ClientTraffic{{Email: email, Up: 10, Down: 30}},
	})
	nodeA := agentA.enroll(t, "fold-a", 2)
	nodeB := agentB.enroll(t, "fold-b", 3)

	inbound := seedTargetInbound(t, svc, 47261, []int{nodeA.Id, nodeB.Id}, email)
	if err := database.GetDB().Model(&model.Inbound{}).Where("id = ?", inbound.Id).
		Update("coefficient", 1.8).Error; err != nil {
		t.Fatalf("set coefficient: %v", err)
	}
	// AddInbound already created the account's client_traffics row
	// (AddClientStat), which is the row the fold lands on.

	// The job's fold, step for step: reconcile (fetch + per-node scale),
	// stamp each node's records from THAT node's email map, one
	// AddTraffic for the merged set, then confirm per node.
	fetched := nodeSvc.ReconcileNodes()
	if len(fetched) != 2 {
		t.Fatalf("ReconcileNodes returned %d nodes, want 2", len(fetched))
	}
	rawByNode := map[int]int64{}
	var traffics []*xray.Traffic
	var clientTraffics []*xray.ClientTraffic
	for _, nt := range fetched {
		rawByNode[nt.Node.Id] = nt.RawTotal
		idByEmail := nodeSvc.NodeEmailInboundMap(nt.Node.Id)
		if got := idByEmail[AccountKeyOf(email)]; got != inbound.Id {
			t.Fatalf("node %d email map = %d, want inbound %d", nt.Node.Id, got, inbound.Id)
		}
		traffics = append(traffics, nt.InboundTraffics...)
		for _, rec := range nt.ClientTraffics {
			rec.InboundId = idByEmail[AccountKeyOf(rec.Email)]
			clientTraffics = append(clientTraffics, rec)
		}
	}
	// Raw totals are pre-multiplier: the quota basis.
	if rawByNode[nodeA.Id] != 400 || rawByNode[nodeB.Id] != 40 {
		t.Fatalf("raw totals = %v, want A=400 B=40", rawByNode)
	}
	if err, _, _, _, _ := svc.AddTraffic(traffics, clientTraffics); err != nil {
		t.Fatalf("AddTraffic: %v", err)
	}
	for _, nt := range fetched {
		nodeSvc.ConfirmNodeTraffic(nt)
	}

	// A portion: (100,300) x2 = (200,600), coefficient 1.8 -> (360,1080).
	// B portion: (10,30) x3 = (30,90), coefficient 1.8 -> (54,162).
	// The coefficient preserves each delta's up/down ratio with the
	// scaled total exact: A total 800x1.8=1440, B total 120x1.8=216.
	got := readTraffic(t, email)
	if got.Up != 360+54 || got.Down != 1080+162 {
		t.Fatalf("folded up/down = %d/%d, want %d/%d", got.Up, got.Down, 414, 1242)
	}
	if got.AllTime != (200+600)+(30+90) {
		t.Fatalf("all_time = %d, want %d (raw after node multipliers, no coefficient)", got.AllTime, 920)
	}

	// Per-node quota: each node is charged ONLY its own raw bytes.
	for node, want := range map[*model.Node]int64{nodeA: 400, nodeB: 40} {
		after, err := nodeSvc.GetNode(node.Id)
		if err != nil {
			t.Fatalf("GetNode: %v", err)
		}
		if after.UsedTraffic != want {
			t.Fatalf("node %s UsedTraffic = %d, want %d (its own raw only)", node.Name, after.UsedTraffic, want)
		}
	}
}
