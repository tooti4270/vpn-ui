package service

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Account templates (phase 1.9): an admin defines a ready-made account shape,
// assigns it to resellers, and a template-only reseller can sell ONLY from
// one. The enforcement tests state the attacks: a create that names no
// template, one that names a template the reseller was never assigned, one
// aimed at an inbound the template does not cover, and one whose posted
// volume/expiry disagree with the template — the wallet must price the
// TEMPLATE in every accepted case and nothing in every refused one.

// seedTemplateWorld builds a super admin, a reseller with the given profile
// and one template (10 GB, 30 days, inbound 1), assigned or not.
func seedTemplateWorld(t *testing.T, profile model.ResellerProfile, assign bool) (*model.User, *model.User, *model.AccountTemplate) {
	t.Helper()
	newInboundDB(t)
	db := database.GetDB()

	super := &model.User{Username: "root", Password: "x", Enable: true, IsSuperAdmin: true}
	if err := db.Create(super).Error; err != nil {
		t.Fatalf("create super admin: %v", err)
	}
	reseller := &model.User{Username: "seller", Password: "x", Enable: true, IsReseller: true}
	if err := db.Create(reseller).Error; err != nil {
		t.Fatalf("create reseller: %v", err)
	}
	profile.UserId = reseller.Id
	profile.CreatedBy = super.Id
	if err := db.Create(&profile).Error; err != nil {
		t.Fatalf("create profile: %v", err)
	}

	rs := &ResellerService{}
	tpl, err := rs.AddTemplate(super, TemplateSpec{
		Name: "10GB / 30d", TotalGB: 10 * gb, DurationDays: 30, InboundIds: []int{1},
	})
	if err != nil {
		t.Fatalf("AddTemplate: %v", err)
	}
	if assign {
		if err := rs.SetResellerTemplates(super, reseller.Id, []int{tpl.Id}); err != nil {
			t.Fatalf("SetResellerTemplates: %v", err)
		}
	}
	return super, reseller, tpl
}

// templateCreateBody is a one-client create request. claimedGB and
// claimedExpiry are what the reseller POSTS; a template in force must
// override both.
func templateCreateBody(t *testing.T, email string, inboundId, templateId int, claimedGB int64, claimedExpiry int64) *model.Inbound {
	t.Helper()
	client := map[string]any{
		"email": email, "totalGB": float64(claimedGB), "expiryTime": float64(claimedExpiry), "enable": true,
	}
	if templateId > 0 {
		client["templateId"] = float64(templateId)
	}
	raw, err := json.Marshal(map[string]any{"clients": []any{client}})
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	return &model.Inbound{Id: inboundId, Settings: string(raw)}
}

func templateSpent(t *testing.T, resellerId int) int64 {
	t.Helper()
	var p model.ResellerProfile
	if err := database.GetDB().Model(&model.ResellerProfile{}).
		Where("user_id = ?", resellerId).First(&p).Error; err != nil {
		t.Fatalf("load profile: %v", err)
	}
	return p.SpentBytes
}

func postedClientField(t *testing.T, data *model.Inbound, key string) int64 {
	t.Helper()
	cm, _, _, err := postedClient(data)
	if err != nil {
		t.Fatalf("postedClient: %v", err)
	}
	return jsonInt64(cm[key])
}

// Template CRUD is scoped by creator, like resellers themselves: a non-super
// admin cannot see, edit or delete another admin's template, while a super
// admin manages all of them.
func TestTemplateCRUDScoping(t *testing.T) {
	newInboundDB(t)
	db := database.GetDB()
	super := &model.User{Username: "root", Password: "x", Enable: true, IsSuperAdmin: true}
	adminA := &model.User{Username: "admin-a", Password: "x", Enable: true}
	adminB := &model.User{Username: "admin-b", Password: "x", Enable: true}
	for _, u := range []*model.User{super, adminA, adminB} {
		if err := db.Create(u).Error; err != nil {
			t.Fatalf("create user: %v", err)
		}
	}
	rs := &ResellerService{}
	tpl, err := rs.AddTemplate(adminA, TemplateSpec{Name: "A's", TotalGB: 5 * gb, DurationDays: 10, InboundIds: []int{1, 2}})
	if err != nil {
		t.Fatalf("AddTemplate: %v", err)
	}
	if tpl.CreatedBy != adminA.Id {
		t.Fatalf("CreatedBy = %d, want the creator %d", tpl.CreatedBy, adminA.Id)
	}

	if list, err := rs.GetTemplates(adminB); err != nil || len(list) != 0 {
		t.Errorf("adminB GetTemplates = %v, %v; want none of adminA's", list, err)
	}
	if err := rs.UpdateTemplate(adminB, tpl.Id, TemplateSpec{Name: "stolen", TotalGB: gb}); !errors.Is(err, ErrTemplateNotFound) {
		t.Errorf("adminB UpdateTemplate err = %v; want ErrTemplateNotFound", err)
	}
	if err := rs.DeleteTemplate(adminB, tpl.Id); !errors.Is(err, ErrTemplateNotFound) {
		t.Errorf("adminB DeleteTemplate err = %v; want ErrTemplateNotFound", err)
	}

	// The creator and a super admin can both manage it.
	if err := rs.UpdateTemplate(adminA, tpl.Id, TemplateSpec{Name: "A2", TotalGB: 6 * gb, DurationDays: 0, InboundIds: []int{2}}); err != nil {
		t.Fatalf("creator UpdateTemplate: %v", err)
	}
	list, err := rs.GetTemplates(super)
	if err != nil || len(list) != 1 {
		t.Fatalf("super GetTemplates = %v, %v; want the one template", list, err)
	}
	if list[0].Name != "A2" || list[0].TotalGB != 6*gb || len(list[0].InboundIds) != 1 || list[0].InboundIds[0] != 2 {
		t.Errorf("after update: %+v; want name A2, 6 GB, inbound [2]", list[0])
	}
	if err := rs.DeleteTemplate(super, tpl.Id); err != nil {
		t.Fatalf("super DeleteTemplate: %v", err)
	}
	if list, _ := rs.GetTemplates(super); len(list) != 0 {
		t.Errorf("after delete GetTemplates = %v; want empty", list)
	}
}

// A template-only reseller who names no template is refused BEFORE charging.
func TestTemplateOnlyCreateWithoutTemplateIsRefusedUncharged(t *testing.T) {
	_, reseller, _ := seedTemplateWorld(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, TemplateOnly: true,
	}, true)
	rs := &ResellerService{}
	data := templateCreateBody(t, "manual", 1, 0, 5*gb, 0)
	if _, err := rs.PrepareClientCreate(reseller, data); !errors.Is(err, ErrTemplateRequired) {
		t.Fatalf("err = %v; want ErrTemplateRequired", err)
	}
	if spent := templateSpent(t, reseller.Id); spent != 0 {
		t.Errorf("SpentBytes = %d; a refused create must not charge", spent)
	}
	var owned int64
	database.GetDB().Model(&model.ResellerClient{}).Where("email = ?", "manual").Count(&owned)
	if owned != 0 {
		t.Error("a ResellerClient row was written for a refused create")
	}
}

// A template the reseller was never assigned is refused, charged nothing —
// including one that exists and belongs to another reseller's set.
func TestTemplateOnlyCreateWithUnassignedTemplateIsRefused(t *testing.T) {
	super, reseller, _ := seedTemplateWorld(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, TemplateOnly: true,
	}, true)
	rs := &ResellerService{}
	other, err := rs.AddTemplate(super, TemplateSpec{Name: "not yours", TotalGB: gb, InboundIds: []int{1}})
	if err != nil {
		t.Fatal(err)
	}
	data := templateCreateBody(t, "sneaky", 1, other.Id, gb, 0)
	if _, err := rs.PrepareClientCreate(reseller, data); !errors.Is(err, ErrTemplateNotAssigned) {
		t.Fatalf("err = %v; want ErrTemplateNotAssigned", err)
	}
	if spent := templateSpent(t, reseller.Id); spent != 0 {
		t.Errorf("SpentBytes = %d; a refused create must not charge", spent)
	}
}

// An assigned template still refuses an inbound it does not cover.
func TestTemplateCreateOnUncoveredInboundIsRefused(t *testing.T) {
	_, reseller, tpl := seedTemplateWorld(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, TemplateOnly: true,
	}, true)
	rs := &ResellerService{}
	data := templateCreateBody(t, "wronginbound", 2, tpl.Id, gb, 0)
	if _, err := rs.PrepareClientCreateFor(reseller, data, []int{2}); !errors.Is(err, ErrTemplateInbound) {
		t.Fatalf("err = %v; want ErrTemplateInbound", err)
	}
	// And via a membership set that adds an uncovered inbound beside the
	// covered addressed one.
	data = templateCreateBody(t, "wronginbound2", 1, tpl.Id, gb, 0)
	if _, err := rs.PrepareClientCreateFor(reseller, data, []int{1, 2}); !errors.Is(err, ErrTemplateInbound) {
		t.Fatalf("membership err = %v; want ErrTemplateInbound", err)
	}
	if spent := templateSpent(t, reseller.Id); spent != 0 {
		t.Errorf("SpentBytes = %d; a refused create must not charge", spent)
	}
}

// The accepted case: the charge is exactly the template's volume and the
// stored account carries the template's volume and duration, even though the
// request claimed wildly different values for both.
func TestTemplateCreateForcesVolumeAndExpiryAndChargesTemplate(t *testing.T) {
	_, reseller, tpl := seedTemplateWorld(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, TemplateOnly: true,
	}, true)
	rs := &ResellerService{}
	before := time.Now()
	data := templateCreateBody(t, "forced", 1, tpl.Id, 999*gb, 12345)
	ticket, err := rs.PrepareClientCreate(reseller, data)
	if err != nil {
		t.Fatalf("PrepareClientCreate: %v", err)
	}
	if ticket.Quote.NewCharged != 10*gb {
		t.Errorf("NewCharged = %d; want exactly the template's %d", ticket.Quote.NewCharged, 10*gb)
	}
	if spent := templateSpent(t, reseller.Id); spent != 10*gb {
		t.Errorf("SpentBytes = %d; want %d", spent, 10*gb)
	}
	if got := postedClientField(t, data, "totalGB"); got != 10*gb {
		t.Errorf("stored totalGB = %d; want the template's %d", got, 10*gb)
	}
	expiry := postedClientField(t, data, "expiryTime")
	wantMin := before.Add(29 * 24 * time.Hour).UnixMilli()
	wantMax := time.Now().Add(31 * 24 * time.Hour).UnixMilli()
	if expiry < wantMin || expiry > wantMax {
		t.Errorf("stored expiryTime = %d; want ~30 days out (%d..%d)", expiry, wantMin, wantMax)
	}
	if _, leaked := func() (any, bool) {
		cm, _, _, _ := postedClient(data)
		v, ok := cm["templateId"]
		return v, ok
	}(); leaked {
		t.Error("templateId leaked into the stored client settings")
	}
}

// With TemplateOnly off and no template named, a create is exactly the
// manual create it always was.
func TestTemplateOptionalResellerManualCreateUnchanged(t *testing.T) {
	_, reseller, _ := seedTemplateWorld(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, TemplateOnly: false,
	}, true)
	rs := &ResellerService{}
	data := templateCreateBody(t, "manualok", 1, 0, 5*gb, 0)
	ticket, err := rs.PrepareClientCreate(reseller, data)
	if err != nil {
		t.Fatalf("PrepareClientCreate: %v", err)
	}
	if ticket.Quote.NewCharged != 5*gb {
		t.Errorf("NewCharged = %d; want the posted %d", ticket.Quote.NewCharged, 5*gb)
	}
	if got := postedClientField(t, data, "totalGB"); got != 5*gb {
		t.Errorf("stored totalGB = %d; want %d", got, 5*gb)
	}
}

// DaysPerGB is the operator's harder rule: with it set, the duration comes
// from the charged volume (10 GB × 2 = 20 days), NOT the template's 30 days.
// The volume still comes from the template.
func TestTemplateDaysPerGBBeatsTemplateDuration(t *testing.T) {
	_, reseller, tpl := seedTemplateWorld(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, TemplateOnly: true, DaysPerGB: 2,
	}, true)
	rs := &ResellerService{}
	before := time.Now()
	data := templateCreateBody(t, "coupled", 1, tpl.Id, 999*gb, 0)
	ticket, err := rs.PrepareClientCreate(reseller, data)
	if err != nil {
		t.Fatalf("PrepareClientCreate: %v", err)
	}
	if ticket.Quote.NewCharged != 10*gb {
		t.Errorf("NewCharged = %d; want the template's %d", ticket.Quote.NewCharged, 10*gb)
	}
	expiry := postedClientField(t, data, "expiryTime")
	wantMin := before.Add(19 * 24 * time.Hour).UnixMilli()
	wantMax := time.Now().Add(21 * 24 * time.Hour).UnixMilli()
	if expiry < wantMin || expiry > wantMax {
		t.Errorf("expiryTime = %d; want ~20 days (DaysPerGB), not the template's 30 (%d..%d)", expiry, wantMin, wantMax)
	}
}
