package controller

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/locale"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"github.com/gin-gonic/gin"
)

// Phase 2.1, end to end: a permission profile overrides an admin's stored
// mask, and an OWN-scope admin's client ownership is house clients on
// accessible inbounds plus the clients of resellers THEY created — never
// another admin's reseller's clients. Same seeded-session pattern as
// idor_test.go: the fixture user objects carry ResolvedProfile exactly as
// session.loadLoginUser populates it in production.

type rbacFixture struct {
	*idorFixture
	ownProfile   *model.PermissionProfile
	ownAdmin     *model.User
	allAdmin     *model.User
	managedEmail string
	otherEmail   string
}

func newRbacFixture(t *testing.T) *rbacFixture {
	t.Helper()
	f := newIdorFixture(t)
	db := database.GetDB()

	all := model.Permission(0)
	for _, d := range model.AllPermissions {
		all |= d.Bit
	}
	ownProfile := &model.PermissionProfile{
		Name: "own-profile", ClientScope: model.ClientScopeOwn,
		Permissions: model.PermAccessInbounds | model.PermPanelSettings,
	}
	allProfile := &model.PermissionProfile{
		Name: "all-profile", ClientScope: model.ClientScopeAll, Permissions: all,
	}
	for _, p := range []*model.PermissionProfile{ownProfile, allProfile} {
		if err := db.Create(p).Error; err != nil {
			t.Fatalf("create profile: %v", err)
		}
	}

	// ownAdmin's STORED mask is every bit: if the profile were ignored, every
	// assertion below about what they cannot do would fail open.
	ownAdmin := &model.User{
		Username: "own-admin", Password: "x", Enable: true,
		Permissions: all, ProfileId: ownProfile.Id, ResolvedProfile: ownProfile,
	}
	// allAdmin's stored mask is ZERO: everything they can do comes from the
	// ALL profile, which is the override working in the other direction.
	allAdmin := &model.User{
		Username: "all-admin", Password: "x", Enable: true,
		Permissions: 0, ProfileId: allProfile.Id, ResolvedProfile: allProfile,
	}
	for _, u := range []*model.User{ownAdmin, allAdmin} {
		if err := db.Create(u).Error; err != nil {
			t.Fatalf("create admin: %v", err)
		}
		if err := db.Create(&model.InboundAccess{UserId: u.Id, InboundId: f.aliInbound.Id}).Error; err != nil {
			t.Fatalf("grant inbound: %v", err)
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
	managed := mkReseller("rbac-managed", ownAdmin.Id)
	other := mkReseller("rbac-other", f.ali.Id)

	// Both resellers' clients sit on ALI's inbound, which ownAdmin holds:
	// the inbound grant alone would wave both through, so the scope is the
	// only thing that separates them.
	if err := db.Model(model.Inbound{}).Where("id = ?", f.aliInbound.Id).
		Update("settings", `{"clients":[`+
			`{"id":"ali-uuid","email":"ali-client","enable":true},`+
			`{"id":"managed-uuid","email":"managed-client","enable":true},`+
			`{"id":"other-uuid","email":"other-client","enable":true}]}`).Error; err != nil {
		t.Fatalf("seed shared inbound: %v", err)
	}
	for email, owner := range map[string]*model.User{
		"managed-client": managed, "other-client": other,
	} {
		if err := db.Create(&xray.ClientTraffic{InboundId: f.aliInbound.Id, Email: email, Enable: true}).Error; err != nil {
			t.Fatalf("traffic row: %v", err)
		}
		if err := db.Create(&model.ResellerClient{Email: email, InboundId: f.aliInbound.Id, UserId: owner.Id}).Error; err != nil {
			t.Fatalf("ledger row: %v", err)
		}
	}
	return &rbacFixture{
		idorFixture: f, ownProfile: ownProfile, ownAdmin: ownAdmin, allAdmin: allAdmin,
		managedEmail: "managed-client", otherEmail: "other-client",
	}
}

func TestProfileMaskOverridesStoredMask(t *testing.T) {
	f := newRbacFixture(t)

	if f.ownAdmin.Can(model.PermCreateClient) {
		t.Error("OWN profile mask (no createClient) did not override the stored all-bits mask")
	}
	if !f.ownAdmin.Can(model.PermPanelSettings) || !f.ownAdmin.Can(model.PermAccessInbounds) {
		t.Error("OWN profile mask lost a bit it carries")
	}
	if f.ownAdmin.ClientScope() != model.ClientScopeOwn {
		t.Errorf("ownAdmin scope = %q; want own", f.ownAdmin.ClientScope())
	}
	if !f.allAdmin.Can(model.PermDeleteClient) {
		t.Error("ALL profile mask did not supply permissions over a zero stored mask")
	}
	if f.allAdmin.ClientScope() != model.ClientScopeAll {
		t.Errorf("allAdmin scope = %q; want all", f.allAdmin.ClientScope())
	}
	// No profile at all: exactly the historical behaviour.
	if !f.reza.Can(model.PermDeleteClient) || f.reza.ClientScope() != model.ClientScopeAll {
		t.Error("a profile-less admin changed behaviour")
	}

	// A reseller ignores a profile entirely, even with one resolved onto the row.
	reseller := &model.User{
		Enable: true, IsReseller: true, ProfileId: f.ownProfile.Id, ResolvedProfile: f.ownProfile,
	}
	if !reseller.Can(model.PermCreateClient) {
		t.Error("reseller lost a derived permission to an attached profile")
	}
	if reseller.Can(model.PermPanelSettings) {
		t.Error("a profile widened a reseller past the derived mask")
	}
}

func TestOwnScopeClientAccessRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newRbacFixture(t)
	get := func(user *model.User, email string) string {
		w := f.as(t, user, http.MethodGet, "/panel/api/inbounds/getClientTraffics/"+email, "")
		return w.Body.String()
	}

	if body := get(f.ownAdmin, f.aliEmail); !strings.Contains(body, `"success":true`) || !strings.Contains(body, f.aliEmail) {
		t.Errorf("OWN admin cannot read a house client on an accessible inbound: %s", body)
	}
	if body := get(f.ownAdmin, f.managedEmail); !strings.Contains(body, `"success":true`) || !strings.Contains(body, f.managedEmail) {
		t.Errorf("OWN admin cannot read their own reseller's client: %s", body)
	}
	if body := get(f.ownAdmin, f.otherEmail); strings.Contains(body, `"success":true`) || strings.Contains(body, f.otherEmail) {
		t.Errorf("OWN admin read another admin's reseller's client off a held inbound: %s", body)
	}
	// ALL scope is the historical answer: the same foreign reseller client on
	// the same held inbound resolves.
	if body := get(f.allAdmin, f.otherEmail); !strings.Contains(body, `"success":true`) {
		t.Errorf("ALL admin lost the historical grant answer for a reseller client: %s", body)
	}

	// The inbound list follows the same rule, and the phase-1.11 opt-in must
	// not widen an OWN admin back to every reseller's clients.
	for _, path := range []string{"/panel/api/inbounds/list", "/panel/api/inbounds/list?showResellerClients=true"} {
		body := f.as(t, f.ownAdmin, http.MethodGet, path, "").Body.String()
		if strings.Contains(body, f.otherEmail) {
			t.Errorf("%s leaked another admin's reseller's client to an OWN admin: %s", path, body)
		}
		if !strings.Contains(body, f.aliEmail) || !strings.Contains(body, f.managedEmail) {
			t.Errorf("%s lost the OWN admin's own clients: %s", path, body)
		}
	}
}

// The profile CRUD and the assignment, driven through the real Admins routes
// as a super admin — the form-to-service seam, like TestAdminFormCarriesEveryField.
func TestProfileRoutesAndAssignment(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newIdorFixture(t)
	_ = f

	super := &model.User{}
	if err := database.GetDB().Model(model.User{}).Where("is_super_admin = ?", true).First(super).Error; err != nil {
		t.Fatalf("no seeded super admin: %v", err)
	}
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("LOGIN_USER_ROW", super)
		c.Set("base_path", "/")
		c.Set("I18n", func(i18nType locale.I18nType, key string, keyParams ...string) string { return key })
		c.Next()
	})
	NewAdminController(r.Group("/panel"))
	post := func(path string, form url.Values) string {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Body.String()
	}

	body := post("/panel/admins/profiles/add", url.Values{
		"name": {"support"}, "clientScope": {"own"}, "permissions": {"accessInbounds", "createClient"},
	})
	if !strings.Contains(body, `"success":true`) {
		t.Fatalf("add profile: %s", body)
	}
	profile := &model.PermissionProfile{}
	if err := database.GetDB().Where("name = ?", "support").First(profile).Error; err != nil {
		t.Fatalf("profile not stored: %v", err)
	}
	if profile.ClientScope != "own" || !profile.Permissions.Has(model.PermCreateClient) {
		t.Errorf("stored profile = %+v", profile)
	}
	if body := post("/panel/admins/profiles/add", url.Values{"name": {"support"}}); strings.Contains(body, `"success":true`) {
		t.Errorf("duplicate profile name was accepted: %s", body)
	}

	// Assign it on create, through the admin form's profileId field.
	body = post("/panel/admins/add", url.Values{
		"username": {"assigned"}, "password": {"pw"}, "enable": {"true"},
		"profileId": {fmt.Sprint(profile.Id)}, "permissions": {"accessInbounds"}, "inboundIds": {""},
	})
	if !strings.Contains(body, `"success":true`) {
		t.Fatalf("add admin with profile: %s", body)
	}
	created := &model.User{}
	if err := database.GetDB().Where("username = ?", "assigned").First(created).Error; err != nil {
		t.Fatalf("created admin missing: %v", err)
	}
	if created.ProfileId != profile.Id {
		t.Errorf("admin ProfileId = %d; want %d (the form's profileId never reached the service)", created.ProfileId, profile.Id)
	}

	// In use: the delete is blocked, and the profile survives.
	if body := post(fmt.Sprintf("/panel/admins/profiles/del/%d", profile.Id), url.Values{}); strings.Contains(body, `"success":true`) {
		t.Errorf("an in-use profile was deleted: %s", body)
	}
	var n int64
	database.GetDB().Model(&model.PermissionProfile{}).Where("id = ?", profile.Id).Count(&n)
	if n != 1 {
		t.Fatal("the blocked delete removed the profile")
	}

	// Unassign via the update form, then the delete goes through.
	body = post(fmt.Sprintf("/panel/admins/update/%d", created.Id), url.Values{
		"username": {"assigned"}, "enable": {"true"}, "profileId": {"0"},
		"permissions": {"accessInbounds"}, "inboundIds": {""},
	})
	if !strings.Contains(body, `"success":true`) {
		t.Fatalf("unassign update: %s", body)
	}
	if body := post(fmt.Sprintf("/panel/admins/profiles/del/%d", profile.Id), url.Values{}); !strings.Contains(body, `"success":true`) {
		t.Errorf("delete after unassign refused: %s", body)
	}
}
