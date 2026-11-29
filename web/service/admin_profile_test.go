package service

import (
	"errors"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Phase 2.1: permission profiles — CRUD invariants, the effective-mask
// resolution, and the OWN/ALL client-scope ownership rule.

func TestPermissionProfileCRUD(t *testing.T) {
	s := newAdminDB(t)

	p, err := s.CreateProfile(" sellers ", model.PermAccessInbounds|model.PermCreateClient, "own")
	if err != nil {
		t.Fatalf("CreateProfile: %v", err)
	}
	if p.Name != "sellers" {
		t.Errorf("name = %q; want trimmed %q", p.Name, "sellers")
	}
	if p.ClientScope != model.ClientScopeOwn {
		t.Errorf("scope = %q; want own", p.ClientScope)
	}
	if _, err := s.CreateProfile("sellers", 0, "all"); !errors.Is(err, ErrProfileNameTaken) {
		t.Errorf("duplicate name: err = %v; want ErrProfileNameTaken", err)
	}
	if _, err := s.CreateProfile("  ", 0, "all"); !errors.Is(err, ErrProfileNameNeeded) {
		t.Errorf("blank name: err = %v; want ErrProfileNameNeeded", err)
	}
	// A bogus scope normalizes to ALL rather than inventing a third state.
	q, err := s.CreateProfile("weird", 0, "everything")
	if err != nil {
		t.Fatalf("CreateProfile weird scope: %v", err)
	}
	if q.ClientScope != model.ClientScopeAll {
		t.Errorf("scope = %q; want all", q.ClientScope)
	}

	if err := s.UpdateProfile(p.Id, "sellers2", model.PermAccessInbounds, "all"); err != nil {
		t.Fatalf("UpdateProfile: %v", err)
	}
	got, err := s.ProfileById(p.Id)
	if err != nil {
		t.Fatalf("ProfileById: %v", err)
	}
	if got.Name != "sellers2" || got.ClientScope != model.ClientScopeAll ||
		got.Permissions != model.PermAccessInbounds {
		t.Errorf("after update: %+v", got)
	}
	if err := s.UpdateProfile(99999, "x", 0, "all"); !errors.Is(err, ErrProfileNotFound) {
		t.Errorf("update missing: err = %v; want ErrProfileNotFound", err)
	}

	// Delete is BLOCKED while an admin is assigned, and works once unassigned.
	admin, err := s.AddAdmin(AdminSpec{
		Username: "profiled", Password: "pw", Enable: true, ProfileId: p.Id,
		Permissions: model.PermDeleteClient,
	})
	if err != nil {
		t.Fatalf("AddAdmin with profile: %v", err)
	}
	if admin.ProfileId != p.Id {
		t.Fatalf("created admin ProfileId = %d; want %d", admin.ProfileId, p.Id)
	}
	if err := s.DeleteProfile(p.Id); !errors.Is(err, ErrProfileInUse) {
		t.Errorf("delete in use: err = %v; want ErrProfileInUse", err)
	}
	if _, err := s.ProfileById(p.Id); err != nil {
		t.Errorf("the blocked delete removed the profile anyway: %v", err)
	}
	spec := AdminSpec{Username: "profiled", Enable: true, Permissions: model.PermDeleteClient}
	if err := s.UpdateAdmin(admin.Id, spec); err != nil {
		t.Fatalf("UpdateAdmin unassign: %v", err)
	}
	if err := s.DeleteProfile(p.Id); err != nil {
		t.Errorf("delete after unassign: %v", err)
	}

	// A bogus profile id is refused at admin create/update, not stored dangling.
	if _, err := s.AddAdmin(AdminSpec{Username: "bogus", Password: "pw", Enable: true, ProfileId: 4242}); !errors.Is(err, ErrProfileNotFound) {
		t.Errorf("AddAdmin bogus profile: err = %v; want ErrProfileNotFound", err)
	}
}

// The profile's mask replaces the stored one, a reseller ignores a profile
// entirely, and ResolveProfile is what loads the profile for Can.
func TestProfileEffectiveMask(t *testing.T) {
	s := newAdminDB(t)
	p, err := s.CreateProfile("narrow", model.PermPanelSettings, "own")
	if err != nil {
		t.Fatalf("CreateProfile: %v", err)
	}
	all := model.Permission(0)
	for _, d := range model.AllPermissions {
		all |= d.Bit
	}
	admin, err := s.AddAdmin(AdminSpec{
		Username: "narrowed", Password: "pw", Enable: true, ProfileId: p.Id, Permissions: all,
	})
	if err != nil {
		t.Fatalf("AddAdmin: %v", err)
	}

	// Unresolved, the stored (wide) mask still answers: resolution is a step
	// the loader performs, and this is why session.loadLoginUser does it.
	if !admin.Can(model.PermCreateClient) {
		t.Fatal("pre-resolution the stored mask should answer")
	}
	s.ResolveProfile(admin)
	if admin.Can(model.PermCreateClient) {
		t.Error("profile mask did not override the stored mask: createClient still held")
	}
	if !admin.Can(model.PermPanelSettings) {
		t.Error("profile mask lost the one bit it carries (panelSettings)")
	}
	if admin.ClientScope() != model.ClientScopeOwn {
		t.Errorf("scope = %q; want own", admin.ClientScope())
	}
	if got := s.ClientScopeFor(admin); got != model.ClientScopeOwn {
		t.Errorf("ClientScopeFor = %q; want own (fresh DB resolution)", got)
	}

	// The Admins list shows the EFFECTIVE slugs, not the stored column.
	views, err := s.GetAdmins()
	if err != nil {
		t.Fatalf("GetAdmins: %v", err)
	}
	for _, v := range views {
		if v.Username != "narrowed" {
			continue
		}
		if len(v.Permissions) != 1 || v.Permissions[0] != "accessPanelSettings" {
			t.Errorf("list permissions = %v; want only the profile's slug", v.Permissions)
		}
		if v.ProfileId != p.Id || v.ProfileName != "narrow" || v.ClientScope != "own" {
			t.Errorf("list profile fields = id %d name %q scope %q", v.ProfileId, v.ProfileName, v.ClientScope)
		}
	}

	// A reseller ignores ProfileId entirely: derived mask, ALL scope here,
	// and ResolveProfile deliberately leaves them unresolved.
	reseller := &model.User{
		Username: "r", Enable: true, IsReseller: true,
		ProfileId: p.Id, ResolvedProfile: p, Permissions: 0,
	}
	if !reseller.Can(model.PermCreateClient) {
		t.Error("reseller lost a derived permission because a profile was attached")
	}
	if reseller.Can(model.PermPanelSettings) {
		t.Error("a profile widened a reseller past the derived mask")
	}
	if reseller.ClientScope() != model.ClientScopeAll {
		t.Error("a profile changed a reseller's scope")
	}
	s.ResolveProfile(reseller)
	if reseller.ResolvedProfile != nil {
		t.Error("ResolveProfile resolved a reseller, whose mask must stay derived")
	}
}

// The OWN/ALL ownership matrix at the service seam every route goes through.
func TestOwnsClientForAdminScopes(t *testing.T) {
	s := newAdminDB(t)
	db := database.GetDB()

	ownProfile, err := s.CreateProfile("own", model.PermAccessInbounds, "own")
	if err != nil {
		t.Fatalf("CreateProfile own: %v", err)
	}
	allProfile, err := s.CreateProfile("all", model.PermAccessInbounds, "all")
	if err != nil {
		t.Fatalf("CreateProfile all: %v", err)
	}
	mkAdmin := func(name string, profileId int) *model.User {
		u, err := s.AddAdmin(AdminSpec{Username: name, Password: "pw", Enable: true, ProfileId: profileId})
		if err != nil {
			t.Fatalf("AddAdmin %s: %v", name, err)
		}
		return u
	}
	ownAdmin := mkAdmin("own-admin", ownProfile.Id)
	allAdmin := mkAdmin("all-admin", allProfile.Id)
	otherAdmin := mkAdmin("other-admin", 0)

	inbound := &model.Inbound{
		UserId: ownAdmin.Id, Tag: "inbound-43001", Port: 43001, Protocol: model.VMESS, Enable: true,
		Settings: `{"clients":[{"id":"h","email":"house@example.com","enable":true},` +
			`{"id":"m","email":"managed@example.com","enable":true},` +
			`{"id":"o","email":"other@example.com","enable":true}]}`,
	}
	if err := db.Create(inbound).Error; err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	for _, u := range []*model.User{ownAdmin, allAdmin} {
		if err := s.GrantInbound(u.Id, inbound.Id); err != nil {
			t.Fatalf("grant: %v", err)
		}
	}

	mkReseller := func(name string, creator int) *model.User {
		r := &model.User{Username: name, Password: "x", Enable: true, IsReseller: true}
		if err := db.Create(r).Error; err != nil {
			t.Fatalf("create reseller: %v", err)
		}
		if err := db.Create(&model.ResellerProfile{UserId: r.Id, CreatedBy: creator}).Error; err != nil {
			t.Fatalf("create reseller profile: %v", err)
		}
		return r
	}
	managed := mkReseller("managed-reseller", ownAdmin.Id)
	other := mkReseller("other-reseller", otherAdmin.Id)
	for email, owner := range map[string]*model.User{
		"managed@example.com": managed, "other@example.com": other,
	} {
		if err := db.Create(&model.ResellerClient{Email: email, InboundId: inbound.Id, UserId: owner.Id}).Error; err != nil {
			t.Fatalf("ledger row: %v", err)
		}
	}

	cases := []struct {
		user  *model.User
		email string
		want  bool
		why   string
	}{
		{ownAdmin, "house@example.com", true, "house client on an accessible inbound"},
		{ownAdmin, "managed@example.com", true, "client of a reseller this admin created"},
		{ownAdmin, "other@example.com", false, "another admin's reseller's client, even on a held inbound"},
		{allAdmin, "house@example.com", true, "ALL scope keeps the historical house answer"},
		{allAdmin, "other@example.com", true, "ALL scope keeps the historical grant answer for reseller clients"},
		{otherAdmin, "other@example.com", false, "no profile (ALL) but no inbound grant either"},
	}
	for _, tc := range cases {
		got, err := s.OwnsClientForAdmin(tc.user, tc.email)
		if err != nil {
			t.Fatalf("OwnsClientForAdmin(%s, %s): %v", tc.user.Username, tc.email, err)
		}
		if got != tc.want {
			t.Errorf("%s / %s = %v; want %v (%s)", tc.user.Username, tc.email, got, tc.want, tc.why)
		}
	}
}
