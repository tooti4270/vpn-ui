package service

import (
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Host CRUD (inbound phase 1.1) against a real DB: create/read/update/
// delete, normalization, ordering, and the enabled-only delivery view.

func TestInboundHostCRUD(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "hosts.db")); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	ib := &model.Inbound{UserId: 1, Tag: "inbound-9443", Port: 9443, Protocol: model.VLESS, Enable: true, Settings: `{"clients":[]}`}
	if err := database.GetDB().Create(ib).Error; err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	var svc InboundHostService

	second, err := svc.AddHost(&model.InboundHost{InboundId: ib.Id, Remark: "b", Address: "b.example", SortOrder: 2, Enable: true})
	if err != nil {
		t.Fatalf("AddHost: %v", err)
	}
	first, err := svc.AddHost(&model.InboundHost{InboundId: ib.Id, Remark: "a", Address: "a.example", SortOrder: 1, Enable: true, Security: "bogus"})
	if err != nil {
		t.Fatalf("AddHost: %v", err)
	}
	if first.Kind != "standard" {
		t.Errorf("kind default = %q, want standard", first.Kind)
	}
	if first.Security != "inherit" {
		t.Errorf("bogus security normalized to %q, want inherit", first.Security)
	}
	if _, err := svc.AddHost(&model.InboundHost{InboundId: 99999, Address: "x.example"}); err == nil {
		t.Error("AddHost on a missing inbound succeeded")
	}

	hosts, err := svc.GetHosts(ib.Id)
	if err != nil || len(hosts) != 2 {
		t.Fatalf("GetHosts: %v hosts=%d", err, len(hosts))
	}
	if hosts[0].Id != first.Id || hosts[1].Id != second.Id {
		t.Errorf("hosts not in SortOrder: %d, %d", hosts[0].Id, hosts[1].Id)
	}

	// Update, including clearing a field and disabling.
	first.Address = ""
	first.Enable = false
	first.SNI = "sni.example"
	if _, err := svc.UpdateHost(first); err != nil {
		t.Fatalf("UpdateHost: %v", err)
	}
	reloaded, err := svc.GetHost(first.Id)
	if err != nil {
		t.Fatalf("GetHost: %v", err)
	}
	if reloaded.Address != "" || reloaded.Enable || reloaded.SNI != "sni.example" {
		t.Errorf("update did not land (incl. zero values): %+v", reloaded)
	}
	// An update must not move a host across inbounds.
	reloaded.InboundId = 99999
	if _, err := svc.UpdateHost(reloaded); err != nil {
		t.Fatalf("UpdateHost cross-inbound guard: %v", err)
	}
	again, _ := svc.GetHost(first.Id)
	if again.InboundId != ib.Id {
		t.Errorf("host moved inbounds: %d", again.InboundId)
	}

	enabled, err := svc.GetEnabledHosts(ib.Id)
	if err != nil || len(enabled) != 1 || enabled[0].Id != second.Id {
		t.Errorf("GetEnabledHosts = %v, %v", enabled, err)
	}

	counts, err := svc.HostCounts([]int{ib.Id})
	if err != nil || counts[ib.Id] != 2 {
		t.Errorf("HostCounts = %v, %v", counts, err)
	}

	if err := svc.DelHost(ib.Id, second.Id); err != nil {
		t.Fatalf("DelHost: %v", err)
	}
	if err := svc.DelHost(ib.Id, second.Id); err == nil {
		t.Error("second DelHost of the same host succeeded")
	}
	hosts, _ = svc.GetHosts(ib.Id)
	if len(hosts) != 1 {
		t.Errorf("after delete: %d hosts", len(hosts))
	}
}

// Rotation fields (1.3) fold onto the stored vocabulary.
func TestNormalizeInboundHostRotation(t *testing.T) {
	h := &model.InboundHost{RotationMode: " STICKY ", RotationTTLMinutes: -5}
	NormalizeInboundHost(h)
	if h.RotationMode != "sticky" || h.RotationTTLMinutes != 0 {
		t.Fatalf("sticky normalize: %+v", h)
	}
	h = &model.InboundHost{RotationMode: "bogus", RotationTTLMinutes: 30}
	NormalizeInboundHost(h)
	if h.RotationMode != "random" || h.RotationTTLMinutes != 30 {
		t.Fatalf("bogus mode must fall back to random: %+v", h)
	}
}
