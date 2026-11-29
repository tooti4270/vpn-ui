package sub

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/service"
)

// Phase 1.6: CDN fronting as a host kind. Front hosts are ordinary
// InboundHost rows with Kind="front": they are delivered alongside
// standard hosts in SortOrder, their Address is the front endpoint,
// and the existing override fields carry the front SNI/Host semantics.

func TestFrontHostDeliveredAlongsideStandard(t *testing.T) {
	ib := hostTestInbound(t, hostTestStream)
	addHost(t, &model.InboundHost{InboundId: ib.Id, Remark: "front", Address: "front.example", Port: 443, SNI: "front-sni.example", HostHeader: "front-host.example", Enable: true, SortOrder: 2, Kind: "front"})
	addHost(t, &model.InboundHost{InboundId: ib.Id, Remark: "std", Address: "std.example", Enable: true, SortOrder: 1, Kind: "standard"})
	got := hostTestService().genVlessLink(ib, hostTestEmail)
	links := strings.Split(got, "\n")
	if len(links) != 2 {
		t.Fatalf("want 2 links (standard + front), got %d: %q", len(links), got)
	}
	if !strings.Contains(links[0], "@std.example:8443") {
		t.Errorf("standard host not first by SortOrder: %q", links[0])
	}
	front := links[1]
	for _, want := range []string{"@front.example:443", "sni=front-sni.example", "host=front-host.example"} {
		if !strings.Contains(front, want) {
			t.Errorf("front link missing %q: %q", want, front)
		}
	}
}

func TestFrontWildcardAddressExpandsWithSalt(t *testing.T) {
	ib := hostTestInbound(t, hostTestStream)
	addHost(t, &model.InboundHost{InboundId: ib.Id, Remark: "front", Address: "*.cdn.example", Enable: true, Kind: "front"})
	s := hostTestService()
	got := s.genVlessLink(ib, hostTestEmail)
	if strings.Contains(got, "*") {
		t.Fatalf("wildcard front address not expanded: %q", got)
	}
	if !strings.Contains(got, ".cdn.example:8443") {
		t.Fatalf("wildcard front address did not expand to a salt subdomain: %q", got)
	}
	// The salt is stable per user: a second render for the same client
	// produces the same front address (the 1.2 mechanism, kind-agnostic).
	if again := s.genVlessLink(ib, hostTestEmail); again != got {
		t.Fatalf("wildcard front expansion not stable per user:\n first=%q\n again=%q", got, again)
	}
}

func TestFrontKindRoundTripsThroughCRUD(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "front.db")); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	ib := &model.Inbound{UserId: 1, Tag: "inbound-9444", Port: 9444, Protocol: model.VLESS, Enable: true, Settings: `{"clients":[]}`}
	if err := database.GetDB().Create(ib).Error; err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	var svc service.InboundHostService
	h, err := svc.AddHost(&model.InboundHost{InboundId: ib.Id, Address: "front.example", Enable: true, Kind: "front"})
	if err != nil {
		t.Fatalf("AddHost front: %v", err)
	}
	if h.Kind != "front" {
		t.Fatalf("kind did not round-trip on create: %q", h.Kind)
	}
	got, err := svc.GetHost(h.Id)
	if err != nil || got.Kind != "front" {
		t.Fatalf("kind did not round-trip on read: %v %q", err, got.Kind)
	}
	got.Kind = "bogus"
	updated, err := svc.UpdateHost(got)
	if err != nil {
		t.Fatalf("UpdateHost: %v", err)
	}
	if updated.Kind != "standard" {
		t.Fatalf("unknown kind should fold to standard, got %q", updated.Kind)
	}
	// ClientSettings validation (1.4) through the same CRUD path.
	if _, err := svc.AddHost(&model.InboundHost{InboundId: ib.Id, Address: "x.example", Enable: true, ClientSettings: `{bad json`}); err == nil {
		t.Fatal("AddHost accepted malformed clientSettings")
	}
}
