package service

import (
	"errors"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// Sub-resellers (phase 2.5): a parent reseller carving subs out of their
// own wallet. The money tests are written the way the rest of the reseller
// suites are — as attempts to mint balance, spend someone else's, or get
// the same bytes back twice — plus the settlement math at delete time,
// which is where a carve that was never quite accounted for would surface.

// subTreeFixture is one creator admin, one unrelated admin, and one parent
// reseller on a fresh DB, with one inbound the parent is granted.
type subTreeFixture struct {
	rs         *ResellerService
	admin      *model.User
	otherAdmin *model.User
	parent     *model.User
	inbound    *model.Inbound
}

func newSubTreeFixture(t *testing.T, parentProfile model.ResellerProfile) *subTreeFixture {
	t.Helper()
	newInboundDB(t)
	db := database.GetDB()
	admin := &model.User{Username: "sub-admin", Password: "x", Enable: true, Permissions: model.PermManageResellers}
	other := &model.User{Username: "sub-other-admin", Password: "x", Enable: true, Permissions: model.PermManageResellers}
	parent := &model.User{Username: "sub-parent", Password: "x", Enable: true, IsReseller: true}
	for _, u := range []*model.User{admin, other, parent} {
		if err := db.Create(u).Error; err != nil {
			t.Fatalf("create user %s: %v", u.Username, err)
		}
	}
	parentProfile.UserId = parent.Id
	if parentProfile.CreatedBy == 0 {
		parentProfile.CreatedBy = admin.Id
	}
	if err := db.Create(&parentProfile).Error; err != nil {
		t.Fatalf("create parent profile: %v", err)
	}
	inbound := &model.Inbound{
		UserId: admin.Id, Tag: "inbound-43001", Port: 43001,
		Protocol: model.VMESS, Enable: false, Settings: `{"clients":[]}`,
	}
	if err := db.Create(inbound).Error; err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	var adminService AdminService
	if err := adminService.GrantInbound(parent.Id, inbound.Id); err != nil {
		t.Fatalf("grant parent: %v", err)
	}
	return &subTreeFixture{rs: &ResellerService{}, admin: admin, otherAdmin: other, parent: parent, inbound: inbound}
}

func subSpecFor(username string) SubSpec {
	return SubSpec{Username: username, Password: "secret", Enable: true}
}

func profileOf(t *testing.T, userId int) model.ResellerProfile {
	t.Helper()
	var p model.ResellerProfile
	if err := database.GetDB().Model(&model.ResellerProfile{}).
		Where("user_id = ?", userId).First(&p).Error; err != nil {
		t.Fatalf("read profile %d: %v", userId, err)
	}
	return p
}

func (f *subTreeFixture) makeSub(t *testing.T, username string, initial int64) *model.User {
	t.Helper()
	sub, err := f.rs.CreateSub(f.parent, subSpecFor(username), initial)
	if err != nil {
		t.Fatalf("CreateSub %s: %v", username, err)
	}
	return sub
}

// seedSubClient puts one sold account on the fixture inbound for the sub:
// the settings entry, the traffic row and the ledger row, the three
// tables every settle path reads. A filler account keeps the inbound
// non-empty whatever the cascade does.
func (f *subTreeFixture) seedSubClient(t *testing.T, sub *model.User, email string, charged, allTime int64, siloId int) {
	t.Helper()
	db := database.GetDB()
	settings := `{"clients":[` +
		`{"id":"uuid-` + email + `","email":"` + email + `","enable":true,"totalGB":10737418240},` +
		`{"id":"uuid-filler","email":"filler","enable":true,"totalGB":1073741824}` +
		`]}`
	if err := db.Model(&model.Inbound{}).Where("id = ?", f.inbound.Id).
		Update("settings", settings).Error; err != nil {
		t.Fatalf("seed settings: %v", err)
	}
	for _, ct := range []xray.ClientTraffic{
		{InboundId: f.inbound.Id, Email: email, Enable: true, Total: charged, AllTime: allTime},
		{InboundId: f.inbound.Id, Email: "filler", Enable: true, Total: gb},
	} {
		if err := db.Create(&ct).Error; err != nil {
			t.Fatalf("seed traffic %s: %v", ct.Email, err)
		}
	}
	if err := db.Create(&model.ResellerClient{
		Email: email, InboundId: f.inbound.Id, UserId: sub.Id,
		SiloId: siloId, ChargedBytes: charged, AllTimeBase: 0,
	}).Error; err != nil {
		t.Fatalf("seed ledger row: %v", err)
	}
}

// --- funding: the carve ---------------------------------------------------------

func TestCreateSubCarvesFromParentWallet(t *testing.T) {
	f := newSubTreeFixture(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, SpentBytes: 10 * gb, AllowSubResellers: true,
	})
	sub := f.makeSub(t, "sub-one", 30*gb)

	parent := profileOf(t, f.parent.Id)
	if parent.SpentBytes != 40*gb {
		t.Errorf("parent SpentBytes = %d; want %d (10 already spent + the 30 carve)", parent.SpentBytes, 40*gb)
	}
	sp := profileOf(t, sub.Id)
	if sp.AllowanceBytes != 30*gb || sp.SpentBytes != 0 {
		t.Errorf("sub profile = allowance %d spent %d; want 30 GB / 0", sp.AllowanceBytes, sp.SpentBytes)
	}
	if sp.ParentId != f.parent.Id {
		t.Errorf("sub ParentId = %d; want the parent's id %d", sp.ParentId, f.parent.Id)
	}
	if sp.CreatedBy != f.admin.Id {
		t.Errorf("sub CreatedBy = %d; want the parent's creator admin %d (copied, so the admin chain manages the sub)", sp.CreatedBy, f.admin.Id)
	}
	if sp.AllowSubResellers {
		t.Error("a sub must never be created with AllowSubResellers set")
	}
	// The sub sells where the parent sells: the grant was copied.
	var grants int64
	database.GetDB().Model(&model.InboundAccess{}).
		Where("user_id = ? AND inbound_id = ?", sub.Id, f.inbound.Id).Count(&grants)
	if grants != 1 {
		t.Errorf("sub inbound grants = %d; want the parent's grant copied", grants)
	}
	// History on both sides: funding-out on the parent, creation on the sub.
	var fundRows, createRows int64
	db := database.GetDB()
	db.Model(&model.ResellerTransaction{}).
		Where("reseller_user_id = ? AND type = ? AND delta_bytes = ?", f.parent.Id, ResellerTxSubFund, -30*gb).Count(&fundRows)
	db.Model(&model.ResellerTransaction{}).
		Where("reseller_user_id = ? AND type = ?", sub.Id, ResellerTxCreate).Count(&createRows)
	if fundRows != 1 || createRows != 1 {
		t.Errorf("history rows: parent sub_fund = %d, sub create = %d; want 1 and 1", fundRows, createRows)
	}
}

func TestCreateSubRejectsCarveBeyondAvailable(t *testing.T) {
	f := newSubTreeFixture(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, SpentBytes: 10 * gb, AllowSubResellers: true,
	})
	_, err := f.rs.CreateSub(f.parent, subSpecFor("sub-greedy"), 91*gb)
	if !errors.Is(err, ErrInsufficientBalance) {
		t.Fatalf("err = %v; want ErrInsufficientBalance (91 > 90 available)", err)
	}
	if got := profileOf(t, f.parent.Id).SpentBytes; got != 10*gb {
		t.Errorf("parent SpentBytes = %d; a refused carve must move nothing", got)
	}
	var users int64
	database.GetDB().Model(&model.User{}).Where("username = ?", "sub-greedy").Count(&users)
	if users != 0 {
		t.Error("the refused sub's user row was created anyway")
	}
}

func TestCreateSubUnlimitedParentStillRecordsCarve(t *testing.T) {
	f := newSubTreeFixture(t, model.ResellerProfile{
		Unlimited: true, AllowSubResellers: true,
	})
	sub := f.makeSub(t, "sub-of-unlimited", 50*gb)
	if got := profileOf(t, f.parent.Id).SpentBytes; got != 50*gb {
		t.Errorf("parent SpentBytes = %d; want the 50 GB carve recorded even though the parent is unlimited", got)
	}
	if got := profileOf(t, sub.Id).AllowanceBytes; got != 50*gb {
		t.Errorf("sub allowance = %d; want 50 GB", got)
	}
}

func TestCreateSubRequiresAllowFlag(t *testing.T) {
	f := newSubTreeFixture(t, model.ResellerProfile{AllowanceBytes: 100 * gb})
	if _, err := f.rs.CreateSub(f.parent, subSpecFor("sub-denied"), gb); !errors.Is(err, ErrSubNotAllowed) {
		t.Fatalf("err = %v; want ErrSubNotAllowed", err)
	}
}

func TestCreateSubRejectsNegativeAllowance(t *testing.T) {
	f := newSubTreeFixture(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, AllowSubResellers: true,
	})
	if _, err := f.rs.CreateSub(f.parent, subSpecFor("sub-negative"), -gb); !errors.Is(err, ErrSubBadAllowance) {
		t.Fatalf("err = %v; want ErrSubBadAllowance (a negative carve would pay the parent)", err)
	}
}

// A sub selling moves the SUB's spent and the parent's not at all: the
// parent's commitment was the carve, recorded once at funding time.
func TestSubSaleDoesNotMoveParentSpent(t *testing.T) {
	f := newSubTreeFixture(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, AllowSubResellers: true,
	})
	sub := f.makeSub(t, "sub-seller", 40*gb)
	if got := profileOf(t, f.parent.Id).SpentBytes; got != 40*gb {
		t.Fatalf("parent spent after carve = %d; want 40 GB", got)
	}
	body := &model.Inbound{Id: f.inbound.Id, Settings: `{"clients":[{"email":"buyer","totalGB":5368709120,"enable":true}]}`}
	ticket, err := f.rs.PrepareClientCreate(sub, body)
	if err != nil {
		t.Fatalf("sub PrepareClientCreate: %v", err)
	}
	if !ticket.Active {
		t.Fatal("the sub's create must reserve against the sub's profile")
	}
	if got := profileOf(t, sub.Id).SpentBytes; got != 5*gb {
		t.Errorf("sub SpentBytes = %d; want the 5 GB sale", got)
	}
	if got := profileOf(t, f.parent.Id).SpentBytes; got != 40*gb {
		t.Errorf("parent SpentBytes = %d; want 40 GB unchanged — the sub's sale is not the parent's", got)
	}
}

// --- recharge / clawback ---------------------------------------------------------

func TestRechargeSubTopUpAndClawbackBounds(t *testing.T) {
	f := newSubTreeFixture(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, AllowSubResellers: true,
	})
	sub := f.makeSub(t, "sub-recharge", 30*gb) // parent spent 30

	if err := f.rs.RechargeSub(f.parent, sub.Id, 20*gb); err != nil {
		t.Fatalf("top-up: %v", err)
	}
	if got := profileOf(t, sub.Id).AllowanceBytes; got != 50*gb {
		t.Errorf("sub allowance = %d; want 50 GB", got)
	}
	if got := profileOf(t, f.parent.Id).SpentBytes; got != 50*gb {
		t.Errorf("parent spent = %d; want 50 GB (the second carve recorded too)", got)
	}
	// Beyond the parent's available (50 left): refused, nothing moves.
	if err := f.rs.RechargeSub(f.parent, sub.Id, 51*gb); !errors.Is(err, ErrInsufficientBalance) {
		t.Fatalf("over-top-up err = %v; want ErrInsufficientBalance", err)
	}
	if got := profileOf(t, sub.Id).AllowanceBytes; got != 50*gb {
		t.Errorf("sub allowance = %d after refused top-up; want 50 GB", got)
	}

	// The sub sells 45 of its 50 (seeded as spent): only 5 is clawback-able.
	db := database.GetDB()
	if err := db.Model(&model.ResellerProfile{}).Where("user_id = ?", sub.Id).
		Update("spent_bytes", 45*gb).Error; err != nil {
		t.Fatalf("seed sub spent: %v", err)
	}
	if err := f.rs.RechargeSub(f.parent, sub.Id, -6*gb); !errors.Is(err, ErrSubClawback) {
		t.Fatalf("clawback err = %v; want ErrSubClawback (6 > 5 available)", err)
	}
	if err := f.rs.RechargeSub(f.parent, sub.Id, -5*gb); err != nil {
		t.Fatalf("clawback within available: %v", err)
	}
	if got := profileOf(t, sub.Id).AllowanceBytes; got != 45*gb {
		t.Errorf("sub allowance = %d; want 45 GB after clawing 5 back", got)
	}
	if got := profileOf(t, f.parent.Id).SpentBytes; got != 45*gb {
		t.Errorf("parent spent = %d; want 45 GB (50 committed − 5 returned)", got)
	}
}

// --- authorization ----------------------------------------------------------------

func TestSubManagementIDOR(t *testing.T) {
	f := newSubTreeFixture(t, model.ResellerProfile{
		AllowanceBytes: 200 * gb, AllowSubResellers: true,
	})
	subA := f.makeSub(t, "sub-a", 20*gb)
	subB := f.makeSub(t, "sub-b", 20*gb)

	// A second top-level reseller, fully entitled to have subs of his own.
	parent2 := &model.User{Username: "sub-parent-2", Password: "x", Enable: true, IsReseller: true}
	db := database.GetDB()
	if err := db.Create(parent2).Error; err != nil {
		t.Fatalf("create parent2: %v", err)
	}
	if err := db.Create(&model.ResellerProfile{
		UserId: parent2.Id, AllowanceBytes: 100 * gb, AllowSubResellers: true, CreatedBy: f.admin.Id,
	}).Error; err != nil {
		t.Fatalf("create parent2 profile: %v", err)
	}

	// Nothing parent2 does can reach sub A: every verb reads not-found.
	if err := f.rs.RechargeSub(parent2, subA.Id, gb); !errors.Is(err, ErrResellerNotFound) {
		t.Errorf("parent2 RechargeSub = %v; want ErrResellerNotFound", err)
	}
	if err := f.rs.UpdateSub(parent2, subA.Id, subSpecFor("sub-a")); !errors.Is(err, ErrResellerNotFound) {
		t.Errorf("parent2 UpdateSub = %v; want ErrResellerNotFound", err)
	}
	if err := f.rs.SetSubEnable(parent2, subA.Id, false); !errors.Is(err, ErrResellerNotFound) {
		t.Errorf("parent2 SetSubEnable = %v; want ErrResellerNotFound", err)
	}
	if _, err := f.rs.DeleteSub(parent2, subA.Id, DeleteModeCascade); !errors.Is(err, ErrResellerNotFound) {
		t.Errorf("parent2 DeleteSub = %v; want ErrResellerNotFound", err)
	}
	list2, err := f.rs.ListSubs(parent2)
	if err != nil {
		t.Fatalf("parent2 ListSubs: %v", err)
	}
	if len(list2.Subs) != 0 {
		t.Errorf("parent2 sees %d subs; want none", len(list2.Subs))
	}

	// A sibling sub cannot reach the other either: sub A aiming at sub B
	// is not sub B's parent, whatever endpoint it tries.
	if err := f.rs.RechargeSub(subA, subB.Id, gb); !errors.Is(err, ErrResellerNotFound) {
		t.Errorf("sibling RechargeSub = %v; want ErrResellerNotFound", err)
	}
	if _, err := f.rs.DeleteSub(subA, subB.Id, DeleteModeCascade); !errors.Is(err, ErrResellerNotFound) {
		t.Errorf("sibling DeleteSub = %v; want ErrResellerNotFound", err)
	}
	// And sub B's accounts are not sub A's: ownership is by user id.
	own, err := f.rs.OwnsClientEmail("anything", subA.Id)
	if err != nil {
		t.Fatalf("OwnsClientEmail: %v", err)
	}
	if own {
		t.Error("sub A reports owning an account it never sold")
	}
	// The real parent sees both subs.
	list, err := f.rs.ListSubs(f.parent)
	if err != nil {
		t.Fatalf("ListSubs: %v", err)
	}
	if len(list.Subs) != 2 {
		t.Errorf("parent sees %d subs; want 2", len(list.Subs))
	}
}

func TestSubCannotCreateSubEvenWithFlagSet(t *testing.T) {
	f := newSubTreeFixture(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, AllowSubResellers: true,
	})
	sub := f.makeSub(t, "sub-nester", 50*gb)
	// Force the flag on in the DB: nesting must fail on ParentId, not on
	// flag hygiene.
	if err := database.GetDB().Model(&model.ResellerProfile{}).Where("user_id = ?", sub.Id).
		Update("allow_sub_resellers", true).Error; err != nil {
		t.Fatalf("force flag: %v", err)
	}
	if _, err := f.rs.CreateSub(sub, subSpecFor("sub-grandchild"), gb); !errors.Is(err, ErrSubNesting) {
		t.Fatalf("err = %v; want ErrSubNesting", err)
	}
}

func TestSubCapsMayNotExceedParentCaps(t *testing.T) {
	f := newSubTreeFixture(t, model.ResellerProfile{
		AllowanceBytes: 500 * gb, AllowSubResellers: true,
		MaxCreateGB: 10, MaxClients: 3,
	})
	// 0 reads as "no cap" everywhere else in this panel; under a capped
	// parent it would be an escape, so it is refused like an overage.
	for name, spec := range map[string]SubSpec{
		"maxCreateGb zero": {Username: "sub-c1", Password: "secret", Enable: true, MaxClients: 2},
		"maxCreateGb over": {Username: "sub-c2", Password: "secret", Enable: true, MaxCreateGB: 11, MaxClients: 2},
		"maxClients zero":  {Username: "sub-c3", Password: "secret", Enable: true, MaxCreateGB: 5},
		"maxClients over":  {Username: "sub-c4", Password: "secret", Enable: true, MaxCreateGB: 5, MaxClients: 4},
	} {
		if _, err := f.rs.CreateSub(f.parent, spec, gb); !errors.Is(err, ErrSubCapOverParent) {
			t.Errorf("%s: err = %v; want ErrSubCapOverParent", name, err)
		}
	}
	// At the parent's caps exactly: allowed.
	ok := SubSpec{Username: "sub-capped-ok", Password: "secret", Enable: true, MaxCreateGB: 10, MaxClients: 3}
	if _, err := f.rs.CreateSub(f.parent, ok, gb); err != nil {
		t.Errorf("create at the parent's caps: %v", err)
	}
}

func TestSubCapsFreeWhenParentUncapped(t *testing.T) {
	f := newSubTreeFixture(t, model.ResellerProfile{
		AllowanceBytes: 900 * gb, AllowSubResellers: true,
	})
	for _, spec := range []SubSpec{
		{Username: "sub-free-0", Password: "secret", Enable: true},
		{Username: "sub-free-big", Password: "secret", Enable: true, MaxCreateGB: 500, MaxClients: 99},
	} {
		if _, err := f.rs.CreateSub(f.parent, spec, gb); err != nil {
			t.Errorf("create %s under an uncapped parent: %v", spec.Username, err)
		}
	}
}

// --- admin side -------------------------------------------------------------------

func TestAdminManageableChainAndRechargeRefusal(t *testing.T) {
	f := newSubTreeFixture(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, AllowSubResellers: true,
	})
	sub := f.makeSub(t, "sub-managed", 20*gb)

	if _, _, err := f.rs.manageable(f.admin, sub.Id); err != nil {
		t.Errorf("creator admin manageable(sub) = %v; want nil", err)
	}
	if _, _, err := f.rs.manageable(f.otherAdmin, sub.Id); !errors.Is(err, ErrResellerNotFound) {
		t.Errorf("other admin manageable(sub) = %v; want ErrResellerNotFound", err)
	}
	// The walk itself: even with the sub's CreatedBy pointing somewhere
	// else entirely, the admin who created the PARENT manages the sub.
	if err := database.GetDB().Model(&model.ResellerProfile{}).Where("user_id = ?", sub.Id).
		Update("created_by", 999999).Error; err != nil {
		t.Fatalf("diverge CreatedBy: %v", err)
	}
	if _, _, err := f.rs.manageable(f.admin, sub.Id); err != nil {
		t.Errorf("manageable via parent walk = %v; want nil", err)
	}
	// Admin funding of a sub is refused: the parent's wallet is the only
	// source a sub's allowance may come from.
	if err := f.rs.Recharge(f.admin, sub.Id, gb); !errors.Is(err, ErrSubFundedByParent) {
		t.Errorf("admin Recharge(sub) = %v; want ErrSubFundedByParent", err)
	}
	// Admin edits of the sub's caps are fine (no allowance involved).
	spec := ResellerSpec{Username: "sub-managed", Enable: true, MaxClients: 7}
	if err := f.rs.UpdateReseller(f.admin, sub.Id, spec); err != nil {
		t.Errorf("admin UpdateReseller(sub) = %v; want nil", err)
	}
	if got := profileOf(t, sub.Id).MaxClients; got != 7 {
		t.Errorf("sub MaxClients = %d; want the admin's edit to land", got)
	}
}

func TestDeleteResellerRefusesParentWithSubs(t *testing.T) {
	f := newSubTreeFixture(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, AllowSubResellers: true,
	})
	f.makeSub(t, "sub-blocking", 10*gb)
	super := &model.User{Id: 424242, IsSuperAdmin: true}
	if _, err := f.rs.DeleteReseller(super, f.parent.Id, DeleteModeCascade); !errors.Is(err, ErrResellerHasSubs) {
		t.Fatalf("err = %v; want ErrResellerHasSubs", err)
	}
	if !resellerExists(t, f.parent.Id) {
		t.Error("the parent was deleted despite the refusal")
	}
}

// --- delete settlement --------------------------------------------------------------

func TestDeleteSubCascadeSettlementMath(t *testing.T) {
	f := newSubTreeFixture(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, AllowSubResellers: true,
	})
	sub := f.makeSub(t, "sub-cascade", 40*gb) // parent spent 40
	// The sub sold a 10 GB account; the customer burned 4 GB of it.
	f.seedSubClient(t, sub, "sub-client", 10*gb, 4*gb, 0)

	// Empty mode with accounts present refuses, like DeleteReseller.
	if _, err := f.rs.DeleteSub(f.parent, sub.Id, ""); !errors.Is(err, ErrResellerHasClients) {
		t.Fatalf("empty mode err = %v; want ErrResellerHasClients", err)
	}

	res, err := f.rs.DeleteSub(f.parent, sub.Id, DeleteModeCascade)
	if err != nil {
		t.Fatalf("DeleteSub cascade: %v", err)
	}
	if res.Deleted != 1 {
		t.Errorf("deleted = %d; want 1", res.Deleted)
	}
	// Parent recovers allowance − raw burned = 40 − 4 = 36 of the carve:
	// spent 40 − 36 = 4, exactly the bytes the customer actually burned.
	if got := profileOf(t, f.parent.Id).SpentBytes; got != 4*gb {
		t.Errorf("parent SpentBytes = %d; want %d (only the burned 4 GB stays committed)", got, 4*gb)
	}
	if resellerExists(t, sub.Id) {
		t.Error("the sub survived its own delete")
	}
	inbound, err := (&InboundService{}).GetInbound(f.inbound.Id)
	if err != nil {
		t.Fatalf("reload inbound: %v", err)
	}
	for _, email := range clientEmailsIn(t, inbound.Settings) {
		if email == "sub-client" {
			t.Error("the cascaded account is still in the inbound settings")
		}
	}
	// The recovery is on the parent's history.
	var recoveries int64
	database.GetDB().Model(&model.ResellerTransaction{}).
		Where("reseller_user_id = ? AND type = ? AND delta_bytes = ?", f.parent.Id, ResellerTxSubRecover, 36*gb).
		Count(&recoveries)
	if recoveries != 1 {
		t.Errorf("sub_recover rows = %d; want 1 carrying the 36 GB recovery", recoveries)
	}
}

func TestDeleteSubKeepTransfersClientsToParent(t *testing.T) {
	f := newSubTreeFixture(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, AllowSubResellers: true,
	})
	sub := f.makeSub(t, "sub-keep", 40*gb) // parent spent 40
	f.seedSubClient(t, sub, "kept-client", 10*gb, 4*gb, 0)

	if _, err := f.rs.DeleteSub(f.parent, sub.Id, DeleteModeKeep); err != nil {
		t.Fatalf("DeleteSub keep: %v", err)
	}
	// The account is the parent's now, charge and all.
	owner, err := f.rs.ClientOwner("kept-client")
	if err != nil || owner == nil {
		t.Fatalf("ClientOwner after keep: %v / %v", owner, err)
	}
	if owner.UserId != f.parent.Id {
		t.Errorf("transferred owner = %d; want the parent %d", owner.UserId, f.parent.Id)
	}
	if owner.ChargedBytes != 10*gb || owner.SiloId != 0 {
		t.Errorf("transferred charge = %d silo %d; want the raw 10 GB on the global wallet", owner.ChargedBytes, owner.SiloId)
	}
	// Settlement: spent = carve 40 − recovery (40 − 4 burned) + the live
	// charge the parent now holds (10) = 14. Deleting that account later
	// refunds its unused 6 against a spent figure that includes the
	// charge, so nothing is minted or stranded.
	if got := profileOf(t, f.parent.Id).SpentBytes; got != 14*gb {
		t.Errorf("parent SpentBytes = %d; want %d", got, 14*gb)
	}
	if resellerExists(t, sub.Id) {
		t.Error("the sub survived its own delete")
	}
}

func TestDeleteSubKeepConvertsSiloCharges(t *testing.T) {
	f := newSubTreeFixture(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, AllowSubResellers: true,
	})
	sub := f.makeSub(t, "sub-keep-silo", 40*gb) // parent spent 40
	db := database.GetDB()
	silo := &model.ResellerSilo{
		ResellerId: sub.Id, InboundId: f.inbound.Id,
		AllowanceBytes: 50 * gb, SpentBytes: 20 * gb, Coefficient: 2,
	}
	if err := db.Create(silo).Error; err != nil {
		t.Fatalf("create sub silo: %v", err)
	}
	// Charged 20 units out of the coefficient-2 silo = 10 raw GB sold;
	// the customer burned 3 raw GB.
	f.seedSubClient(t, sub, "silo-client", 20*gb, 3*gb, silo.Id)

	if _, err := f.rs.DeleteSub(f.parent, sub.Id, DeleteModeKeep); err != nil {
		t.Fatalf("DeleteSub keep (silo): %v", err)
	}
	owner, err := f.rs.ClientOwner("silo-client")
	if err != nil || owner == nil {
		t.Fatalf("ClientOwner after keep: %v / %v", owner, err)
	}
	if owner.UserId != f.parent.Id || owner.SiloId != 0 {
		t.Errorf("transferred row = owner %d silo %d; want the parent and no silo", owner.UserId, owner.SiloId)
	}
	if owner.ChargedBytes != 10*gb {
		t.Errorf("converted charge = %d; want floor(20 / 2) = 10 GB raw", owner.ChargedBytes)
	}
	// spent = 40 − (40 − 3 burned) + 10 converted = 13.
	if got := profileOf(t, f.parent.Id).SpentBytes; got != 13*gb {
		t.Errorf("parent SpentBytes = %d; want %d", got, 13*gb)
	}
	// The sub's silo rows died with the sub.
	var silos int64
	db.Model(&model.ResellerSilo{}).Where("reseller_id = ?", sub.Id).Count(&silos)
	if silos != 0 {
		t.Error("the sub's silo survived the delete")
	}
}

func TestDeleteSubChildlessRecoversWholeCarve(t *testing.T) {
	f := newSubTreeFixture(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, SpentBytes: 10 * gb, AllowSubResellers: true,
	})
	sub := f.makeSub(t, "sub-childless", 30*gb) // parent spent 40
	if _, err := f.rs.DeleteSub(f.parent, sub.Id, ""); err != nil {
		t.Fatalf("childless DeleteSub: %v", err)
	}
	if got := profileOf(t, f.parent.Id).SpentBytes; got != 10*gb {
		t.Errorf("parent SpentBytes = %d; want the pre-carve 10 GB (nothing was burned)", got)
	}
}

// An admin deleting a sub goes through the same settlement: the recovery
// lands on the parent, not on the admin's house.
func TestAdminDeleteSubSettlesToParent(t *testing.T) {
	f := newSubTreeFixture(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, AllowSubResellers: true,
	})
	sub := f.makeSub(t, "sub-admin-deleted", 25*gb) // parent spent 25
	if _, err := f.rs.DeleteReseller(f.admin, sub.Id, DeleteModeCascade); err != nil {
		t.Fatalf("admin DeleteReseller(sub): %v", err)
	}
	if got := profileOf(t, f.parent.Id).SpentBytes; got != 0 {
		t.Errorf("parent SpentBytes = %d; want 0 (the whole un-burned carve recovered)", got)
	}
	if resellerExists(t, sub.Id) {
		t.Error("the sub survived the admin delete")
	}
}

// --- cutoff & reporting -------------------------------------------------------------

func TestCutoffWorkerIncludesSubs(t *testing.T) {
	f := newSubTreeFixture(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, AllowSubResellers: true,
	})
	spec := subSpecFor("sub-expired")
	spec.ExpireAt = time.Now().Unix() - 3600
	sub, err := f.rs.CreateSub(f.parent, spec, 10*gb)
	if err != nil {
		t.Fatalf("CreateSub expired: %v", err)
	}
	if err := f.rs.EvaluateCutoffs(time.Now()); err != nil {
		t.Fatalf("EvaluateCutoffs: %v", err)
	}
	sp := profileOf(t, sub.Id)
	if !sp.AutoDisabled || sp.AutoDisabledReason != CutoffReasonExpired {
		t.Errorf("sub cutoff state = autoDisabled %v reason %q; want an expired cutoff", sp.AutoDisabled, sp.AutoDisabledReason)
	}
	var u model.User
	if err := database.GetDB().Where("id = ?", sub.Id).First(&u).Error; err != nil {
		t.Fatalf("reload sub user: %v", err)
	}
	if u.Enable {
		t.Error("the expired sub's login is still enabled after the cutoff")
	}
	// The parent is untouched by its sub's cutoff.
	if pp := profileOf(t, f.parent.Id); pp.AutoDisabled {
		t.Error("the parent was cut off for its sub's expiry")
	}
}

func TestSubtreeAggregateMath(t *testing.T) {
	f := newSubTreeFixture(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, SpentBytes: 10 * gb, AllowSubResellers: true,
	})
	sub1 := f.makeSub(t, "sub-agg-1", 30*gb)
	sub2 := f.makeSub(t, "sub-agg-2", 20*gb)
	db := database.GetDB()
	// Sales on the subs (seeded spent) and accounts across the tree.
	if err := db.Model(&model.ResellerProfile{}).Where("user_id = ?", sub1.Id).
		Update("spent_bytes", 5*gb).Error; err != nil {
		t.Fatalf("seed sub1 spent: %v", err)
	}
	seed := []struct {
		email string
		owner int
	}{
		{"agg-parent-client", f.parent.Id},
		{"agg-sub1-a", sub1.Id}, {"agg-sub1-b", sub1.Id},
		{"agg-sub2-a", sub2.Id},
	}
	for _, row := range seed {
		if err := db.Create(&model.ResellerClient{
			Email: row.email, InboundId: f.inbound.Id, UserId: row.owner, ChargedBytes: gb,
		}).Error; err != nil {
			t.Fatalf("seed client %s: %v", row.email, err)
		}
	}
	totals, err := f.rs.SubtreeFor(f.parent.Id)
	if err != nil {
		t.Fatalf("SubtreeFor: %v", err)
	}
	// Parent spent is 10 (seeded) + 30 + 20 carves = 60 by now; the
	// aggregate's spent is own (60) + sub1 (5) + sub2 (0).
	want := SubtreeTotals{
		AllowanceBytes: 150 * gb, SpentBytes: 65 * gb,
		AvailableBytes: (100*gb - 60*gb) + (30*gb - 5*gb) + 20*gb,
		ClientCount:    4, SubCount: 2,
	}
	if totals != want {
		t.Errorf("subtree = %+v; want %+v", totals, want)
	}

	// The same figures ride the admin list payload, with the tree badges.
	super := &model.User{Id: 31337, IsSuperAdmin: true}
	views, err := f.rs.GetResellers(super)
	if err != nil {
		t.Fatalf("GetResellers: %v", err)
	}
	byId := map[int]ResellerView{}
	for _, v := range views {
		byId[v.Id] = v
	}
	pv, ok := byId[f.parent.Id]
	if !ok {
		t.Fatal("parent missing from the list")
	}
	if !pv.AllowSubResellers || pv.Subtree == nil || pv.Subtree.SubCount != 2 {
		t.Errorf("parent view = allowSubs %v subtree %+v; want the flag and 2 subs", pv.AllowSubResellers, pv.Subtree)
	}
	sv, ok := byId[sub1.Id]
	if !ok {
		t.Fatal("sub missing from the list")
	}
	if sv.ParentId != f.parent.Id || sv.ParentUsername != "sub-parent" {
		t.Errorf("sub view = parentId %d parentUsername %q; want the parent's id and name", sv.ParentId, sv.ParentUsername)
	}
}
