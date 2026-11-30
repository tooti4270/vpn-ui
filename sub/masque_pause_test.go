package sub

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// MASQUE delivery while the panel server runs the previous stable core
// (core switch): the local entry is withheld — the inbound is paused
// locally, so its link would connect to nothing — while node entries
// keep flowing, because a node's core is its own. On the new core the
// local entry returns. The inbound row is never modified.

func masqueTargetInbound(t *testing.T, targets []int) (*model.Inbound, *model.Node) {
	t.Helper()
	if err := database.InitDB(filepath.Join(t.TempDir(), "masque-pause.db")); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	nodeA := targetTestNode(t, "NodeA", "node-a.example")
	ib := &model.Inbound{
		Remark: "MQ", Enable: true, Port: 8443, Protocol: model.MASQUE, Tag: "inbound-8443",
		Settings:       `{"clients":[{"email":"u@test","password":"pw","enable":true,"subId":"sub1"}],"address":["10.14.0.1/24","fd14::1/64"]}`,
		StreamSettings: `{"network":"masque","security":"tls","masqueSettings":{"path":"/.well-known/masque/ip/*/*/"},"tlsSettings":{"serverName":"mq.example.com","alpn":["h3"]}}`,
	}
	if err := database.GetDB().Create(ib).Error; err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	for i, nodeId := range targets {
		resolved := nodeId
		if nodeId == -1 {
			resolved = nodeA.Id
		}
		addTarget(t, ib.Id, resolved, i)
	}
	t.Cleanup(func() {
		database.GetDB().Where("inbound_id = ?", ib.Id).Delete(&model.InboundTarget{})
		database.GetDB().Delete(&model.Inbound{}, ib.Id)
	})
	return ib, nodeA
}

func TestMasqueLocalEntryPausedOnLegacyCore(t *testing.T) {
	ib, nodeA := masqueTargetInbound(t, []int{0, -1})
	s := hostTestService()

	xray.SetLocalCoreVersion("26.4.17")
	defer xray.SetLocalCoreVersion("26.11.9")

	got := s.getLinks(ib, hostTestEmail)
	if strings.Contains(got, "panel.example") {
		t.Errorf("legacy core: local entry was delivered, want it paused:\n%s", got)
	}
	if !strings.Contains(got, "node-a.example") {
		t.Errorf("legacy core: node entry missing, want it delivered:\n%s", got)
	}
	copies := s.fanOutTargets(ib)
	if len(copies) != 1 || copies[0].NodeId != nodeA.Id {
		t.Fatalf("legacy core: fanOutTargets = %v, want only the node copy", copies)
	}

	// Back on the new core the local entry returns.
	xray.SetLocalCoreVersion("26.11.9")
	got = s.getLinks(ib, hostTestEmail)
	if !strings.Contains(got, "panel.example") || !strings.Contains(got, "node-a.example") {
		t.Errorf("new core: want both local and node entries:\n%s", got)
	}
	if copies := s.fanOutTargets(ib); len(copies) != 2 {
		t.Fatalf("new core: fanOutTargets = %d copies, want 2", len(copies))
	}
}

func TestMasqueLocalOnlyEntryVanishesOnLegacyCore(t *testing.T) {
	ib, _ := masqueTargetInbound(t, []int{0})
	s := hostTestService()

	xray.SetLocalCoreVersion("26.4.17")
	defer xray.SetLocalCoreVersion("26.11.9")

	if got := s.getLinks(ib, hostTestEmail); got != "" {
		t.Errorf("legacy core, local-only masque: getLinks = %q, want no entry", got)
	}
	if copies := s.fanOutTargets(ib); len(copies) != 0 {
		t.Errorf("legacy core, local-only masque: fanOutTargets = %d copies, want 0", len(copies))
	}
}
