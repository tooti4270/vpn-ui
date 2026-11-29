package service

import (
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Phase 1.11 on the Inbounds list: the same shared inbound the reseller
// fixture builds, read through the LIST entry point. An admin sees only the
// house client by default; the opt-in and the legacy entry point both keep
// the full list; a reseller's answer does not depend on the flag at all.

func TestGetInboundsForListHidesResellerClientsFromAdminByDefault(t *testing.T) {
	f := newResellerFixture(t, "resellers-client")

	inbounds, err := f.svc.GetInboundsForList(f.admin, false)
	if err != nil {
		t.Fatalf("GetInboundsForList (default): %v", err)
	}
	if got := clientEmailsIn(t, inbounds[0].Settings); len(got) != 1 || got[0] != "admins-client" {
		t.Errorf("default list settings clients = %v, want only admins-client: the "+
			"reseller's customer is on the admin's list unasked", got)
	}
	if got := statEmailsIn(inbounds[0].ClientStats); len(got) != 1 || got[0] != "admins-client" {
		t.Errorf("default list client stats = %v, want only admins-client", got)
	}
	// The inbound's own counters are rescoped to what is left, so the totals
	// band cannot report the hidden client's usage either (the fixture seeds
	// up 1 / down 2 per client).
	if inbounds[0].Up != 1 || inbounds[0].Down != 2 {
		t.Errorf("default list inbound usage = %d/%d, want 1/2: the totals still "+
			"count the hidden client", inbounds[0].Up, inbounds[0].Down)
	}
}

func TestGetInboundsForListOptInAndLegacyPathShowEverything(t *testing.T) {
	f := newResellerFixture(t, "resellers-client")

	for name, fetch := range map[string]func() ([]*model.Inbound, error){
		"opt-in": func() ([]*model.Inbound, error) { return f.svc.GetInboundsForList(f.admin, true) },
		"legacy": func() ([]*model.Inbound, error) { return f.svc.GetInboundsFor(f.admin) },
	} {
		inbounds, err := fetch()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := clientEmailsIn(t, inbounds[0].Settings); len(got) != 2 {
			t.Errorf("%s list settings clients = %v, want both accounts", name, got)
		}
		if got := statEmailsIn(inbounds[0].ClientStats); len(got) != 2 {
			t.Errorf("%s list client stats = %v, want both accounts", name, got)
		}
	}
}

// The hiding narrows the payload, never the store: after a filtered read the
// stored settings still carry both clients.
func TestGetInboundsForListDoesNotMutateStoredSettings(t *testing.T) {
	f := newResellerFixture(t, "resellers-client")

	if _, err := f.svc.GetInboundsForList(f.admin, false); err != nil {
		t.Fatalf("GetInboundsForList: %v", err)
	}
	var stored model.Inbound
	if err := database.GetDB().Where("id = ?", f.inbound.Id).First(&stored).Error; err != nil {
		t.Fatalf("reload inbound: %v", err)
	}
	if got := clientEmailsIn(t, stored.Settings); len(got) != 2 {
		t.Errorf("stored settings clients = %v, want both: the list filter wrote "+
			"its narrowing back to the database", got)
	}
}

// Super admins get the same default as ordinary admins.
func TestGetInboundsForListHidesResellerClientsFromSuperAdmin(t *testing.T) {
	f := newResellerFixture(t, "resellers-client")
	super := &model.User{Username: "the-super", Password: "x", Enable: true, IsSuperAdmin: true}
	if err := database.GetDB().Create(super).Error; err != nil {
		t.Fatalf("create super admin: %v", err)
	}

	inbounds, err := f.svc.GetInboundsForList(super, false)
	if err != nil {
		t.Fatalf("GetInboundsForList (super): %v", err)
	}
	if got := clientEmailsIn(t, inbounds[0].Settings); len(got) != 1 || got[0] != "admins-client" {
		t.Errorf("super admin's default list = %v, want only admins-client", got)
	}
}

// A reseller caller's list is their own accounts with the flag on, off, or
// absent: the parameter is an admin's ask and changes nothing for them.
func TestGetInboundsForListLeavesResellerCallersUnchanged(t *testing.T) {
	f := newResellerFixture(t, "resellers-client")

	for _, show := range []bool{false, true} {
		inbounds, err := f.svc.GetInboundsForList(f.reseller, show)
		if err != nil {
			t.Fatalf("GetInboundsForList (reseller, show=%v): %v", show, err)
		}
		if got := clientEmailsIn(t, inbounds[0].Settings); len(got) != 1 || got[0] != "Resellers-Client" {
			t.Errorf("reseller's list (show=%v) = %v, want only their own client", show, got)
		}
	}
}
