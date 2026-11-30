package service

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// Phase 2.2: per-inbound balance silos. The properties under test are the
// accounting ones: which bucket a charge lands in, in which units, and that
// a bucket's exhaustion stops only its own inbound.

func siloCreateBody(email string, inboundId int, total int64) *model.Inbound {
	raw, err := json.Marshal(map[string]any{"clients": []any{map[string]any{
		"email": email, "totalGB": float64(total), "enable": true,
	}}})
	if err != nil {
		panic(err)
	}
	return &model.Inbound{Id: inboundId, Settings: string(raw)}
}

func seedSilo(t *testing.T, resellerId, inboundId int, allowance int64, coeff float64) *model.ResellerSilo {
	t.Helper()
	silo := &model.ResellerSilo{
		ResellerId: resellerId, InboundId: inboundId,
		AllowanceBytes: allowance, Coefficient: coeff,
	}
	if err := database.GetDB().Create(silo).Error; err != nil {
		t.Fatalf("create silo: %v", err)
	}
	return silo
}

func siloSpent(t *testing.T, siloId int) int64 {
	t.Helper()
	var silo model.ResellerSilo
	if err := database.GetDB().Model(&model.ResellerSilo{}).
		Where("id = ?", siloId).First(&silo).Error; err != nil {
		t.Fatalf("read silo: %v", err)
	}
	return silo.SpentBytes
}

func ledgerRow(t *testing.T, email string) *model.ResellerClient {
	t.Helper()
	rc := &model.ResellerClient{}
	if err := database.GetDB().Model(&model.ResellerClient{}).
		Where("email = ?", email).First(rc).Error; err != nil {
		t.Fatalf("read ledger row %s: %v", email, err)
	}
	return rc
}

// --- Quote: coefficient arithmetic ----------------------------------------------

// Charged units are ceil(raw × coefficient), availability is the silo's, and
// Unlimited does not bypass a silo.
func TestQuoteSiloCoefficientAndAvailability(t *testing.T) {
	silo := func(allowance, spent int64, coeff float64) *model.ResellerSilo {
		return &model.ResellerSilo{AllowanceBytes: allowance, SpentBytes: spent, Coefficient: coeff}
	}
	runQuoteCases(t, []quoteCase{
		{
			name:        "coefficient 2 charges double",
			in:          QuoteInput{Profile: limitedReseller(100*gb, 0), Create: true, NewTotal: 10 * gb, Silo: silo(100*gb, 0, 2)},
			wantDelta:   20 * gb,
			wantCharged: 20 * gb,
		},
		{
			name:        "coefficient rounds up: 3 raw bytes at 1.5 cost 5 units",
			in:          QuoteInput{Profile: limitedReseller(100*gb, 0), Create: true, NewTotal: 3, Silo: silo(100*gb, 0, 1.5)},
			wantDelta:   5,
			wantCharged: 5,
		},
		{
			name:    "the silo's availability binds, not the wallet's",
			in:      QuoteInput{Profile: limitedReseller(1000*gb, 0), Create: true, NewTotal: 10 * gb, Silo: silo(10*gb, 0, 2)},
			wantErr: ErrInsufficientBalance,
		},
		{
			name:    "an unlimited reseller is still bound by a silo",
			in:      QuoteInput{Profile: unlimitedReseller(), Create: true, NewTotal: 10 * gb, Silo: silo(10*gb, 0, 2)},
			wantErr: ErrInsufficientBalance,
		},
		{
			name:    "an unlimited account out of a silo is refused even for an unlimited reseller",
			in:      QuoteInput{Profile: unlimitedReseller(), Create: true, NewTotal: 0, Silo: silo(10*gb, 0, 1)},
			wantErr: ErrUnlimitedAccount,
		},
		{
			name: "a top-up converts only the raw delta",
			in: QuoteInput{Profile: limitedReseller(100*gb, 0), OldTotal: 5 * gb, NewTotal: 8 * gb,
				OldCharged: 10 * gb, Silo: silo(100*gb, 10*gb, 2)},
			wantDelta:   6 * gb,
			wantCharged: 16 * gb,
		},
		{
			name: "a deduct refunds the unused part in charged units",
			in: QuoteInput{Profile: limitedReseller(100*gb, 0), OldTotal: 10 * gb, NewTotal: 6 * gb,
				OldCharged: 20 * gb, Consumed: 0, Silo: silo(100*gb, 20*gb, 2)},
			wantDelta:   -8 * gb,
			wantCharged: 12 * gb,
		},
		{
			name: "a deduct clamps at raw consumption, converted",
			in: QuoteInput{Profile: limitedReseller(100*gb, 0), OldTotal: 10 * gb, NewTotal: 6 * gb,
				OldCharged: 20 * gb, Consumed: 8 * gb, Silo: silo(100*gb, 20*gb, 2)},
			wantDelta:   -4 * gb, // only 2 raw GB were unused, at coeff 2
			wantCharged: 16 * gb,
		},
	})
}

// --- create routing ---------------------------------------------------------------

// A create on a silo inbound charges the silo (in units) and nothing else;
// exhausting the silo blocks only that inbound.
func TestSiloCreateChargesSiloAndExhaustionIsPerInbound(t *testing.T) {
	reseller := seedCapsReseller(t, model.ResellerProfile{AllowanceBytes: 100 * gb})
	inA := seedCapsInbound(t, 42101)
	inB := seedCapsInbound(t, 42102)
	silo := seedSilo(t, reseller.Id, inA.Id, 10*gb, 2)

	rs := &ResellerService{}
	ticket, err := rs.PrepareClientCreate(reseller, siloCreateBody("silo-one", inA.Id, 4*gb))
	if err != nil {
		t.Fatalf("create on silo inbound: %v", err)
	}
	if ticket.SiloId != silo.Id {
		t.Errorf("ticket SiloId = %d; want %d", ticket.SiloId, silo.Id)
	}
	if got := siloSpent(t, silo.Id); got != 8*gb {
		t.Errorf("silo SpentBytes = %d; want %d (4 raw GB at coeff 2)", got, 8*gb)
	}
	if got := capsSpent(t, reseller.Id); got != 0 {
		t.Errorf("global SpentBytes = %d; a silo create must not touch the wallet", got)
	}
	if rc := ledgerRow(t, "silo-one"); rc.SiloId != silo.Id || rc.ChargedBytes != 8*gb {
		t.Errorf("ledger row = %+v; want SiloId %d and ChargedBytes %d", rc, silo.Id, 8*gb)
	}

	// 2 charged units remain in the silo: a 1 raw GB create at coeff 2
	// needs exactly those 2 units.
	if _, err := rs.PrepareClientCreate(reseller, siloCreateBody("silo-two", inA.Id, gb)); err != nil {
		t.Fatalf("create filling the silo exactly: %v", err)
	}
	// Now exhausted: one more byte on THIS inbound is refused...
	if _, err := rs.PrepareClientCreate(reseller, siloCreateBody("silo-three", inA.Id, 1)); !errors.Is(err, ErrInsufficientBalance) {
		t.Fatalf("err = %v; want ErrInsufficientBalance from the exhausted silo", err)
	}
	// ...but the global wallet still sells on an inbound with no silo.
	ticketB, err := rs.PrepareClientCreate(reseller, siloCreateBody("global-one", inB.Id, 5*gb))
	if err != nil {
		t.Fatalf("create on the non-silo inbound after silo exhaustion: %v", err)
	}
	if ticketB.SiloId != 0 {
		t.Errorf("global ticket SiloId = %d; want 0", ticketB.SiloId)
	}
	if got := capsSpent(t, reseller.Id); got != 5*gb {
		t.Errorf("global SpentBytes = %d; want %d", got, 5*gb)
	}
	if rc := ledgerRow(t, "global-one"); rc.SiloId != 0 || rc.ChargedBytes != 5*gb {
		t.Errorf("global ledger row = %+v; want SiloId 0 and raw ChargedBytes", rc)
	}
}

// Rolling back a failed silo create restores the SILO's spent and drops the
// ledger row; the wallet was never involved.
func TestSiloCreateRollbackRestoresSilo(t *testing.T) {
	reseller := seedCapsReseller(t, model.ResellerProfile{AllowanceBytes: 100 * gb})
	inA := seedCapsInbound(t, 42103)
	silo := seedSilo(t, reseller.Id, inA.Id, 50*gb, 3)

	rs := &ResellerService{}
	ticket, err := rs.PrepareClientCreate(reseller, siloCreateBody("rolled", inA.Id, 5*gb))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if got := siloSpent(t, silo.Id); got != 15*gb {
		t.Fatalf("silo SpentBytes = %d; want %d before rollback", got, 15*gb)
	}
	if err := rs.Rollback(ticket); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if got := siloSpent(t, silo.Id); got != 0 {
		t.Errorf("silo SpentBytes = %d after rollback; want 0", got)
	}
	var rows int64
	database.GetDB().Model(&model.ResellerClient{}).Where("email = ?", "rolled").Count(&rows)
	if rows != 0 {
		t.Error("the ledger row survived the rollback")
	}
}

// --- update / reset routing ---------------------------------------------------------

// An edit addressed to ANOTHER inbound still routes by the ledger row's
// SiloId, at that silo's coefficient — even when the addressed inbound has
// its own, different silo.
func TestSiloUpdateRoutesByLedgerNotRequestInbound(t *testing.T) {
	f := newMembershipFixture(t, model.ResellerProfile{AllowanceBytes: 100 * gb}, 10*gb)
	homeSilo := seedSilo(t, f.reseller.Id, f.home.Id, 100*gb, 2)
	awaySilo := seedSilo(t, f.reseller.Id, f.away.Id, 100*gb, 5)
	// The account was sold on home at coeff 2: 5 raw GB hold 10 units there.
	database.GetDB().Model(&model.ResellerSilo{}).Where("id = ?", homeSilo.Id).Update("spent_bytes", 10*gb)
	database.GetDB().Model(&model.ResellerClient{}).Where("email = ?", "sold-one").Update("silo_id", homeSilo.Id)

	data := &model.Inbound{
		Id:       f.away.Id, // addressed to AWAY, whose silo would charge coeff 5
		Protocol: model.VMESS,
		Settings: `{"clients":[{"id":"uuid-sold-one","email":"sold-one","enable":true,"totalGB":8589934592}]}`,
	}
	ticket, err := f.rs.PrepareClientUpdate(f.reseller, data, "uuid-sold-one")
	if err != nil {
		t.Fatalf("PrepareClientUpdate: %v", err)
	}
	if ticket.SiloId != homeSilo.Id {
		t.Errorf("ticket SiloId = %d; want the ledger's home silo %d", ticket.SiloId, homeSilo.Id)
	}
	// Top-up of 3 raw GB at the HOME coefficient 2: +6 units there.
	if got := siloSpent(t, homeSilo.Id); got != 16*gb {
		t.Errorf("home silo SpentBytes = %d; want %d", got, 16*gb)
	}
	if got := siloSpent(t, awaySilo.Id); got != 0 {
		t.Errorf("away silo SpentBytes = %d; the request's inbound must not be charged", got)
	}
	if got := f.spent(t); got != 0 {
		t.Errorf("global SpentBytes = %d; want 0", got)
	}
	if rc := ledgerRow(t, "sold-one"); rc.ChargedBytes != 16*gb || rc.SiloId != homeSilo.Id {
		t.Errorf("ledger row = %+v; want ChargedBytes %d in silo %d", rc, 16*gb, homeSilo.Id)
	}
}

// A reset is priced in charged units against the account's own bucket.
func TestSiloResetChargesSilo(t *testing.T) {
	reseller := seedCapsReseller(t, model.ResellerProfile{AllowanceBytes: 100 * gb, SpentBytes: 0})
	inA := seedCapsInbound(t, 42104)
	silo := seedSilo(t, reseller.Id, inA.Id, 50*gb, 2)
	database.GetDB().Model(&model.ResellerSilo{}).Where("id = ?", silo.Id).Update("spent_bytes", 10*gb)
	if err := database.GetDB().Create(&model.ResellerClient{
		Email: "reset-me", InboundId: inA.Id, UserId: reseller.Id, SiloId: silo.Id, ChargedBytes: 10 * gb,
	}).Error; err != nil {
		t.Fatalf("ledger row: %v", err)
	}
	if err := database.GetDB().Create(&xray.ClientTraffic{
		InboundId: inA.Id, Email: "reset-me", Enable: true, Total: 5 * gb, Up: gb, Down: gb,
	}).Error; err != nil {
		t.Fatalf("traffic row: %v", err)
	}
	rs := &ResellerService{}
	if _, err := rs.PrepareClientReset(reseller, "reset-me"); err != nil {
		t.Fatalf("PrepareClientReset: %v", err)
	}
	// Cleared 2 raw GB at coeff 2 = 4 units on top of the 10 already held.
	if got := siloSpent(t, silo.Id); got != 14*gb {
		t.Errorf("silo SpentBytes = %d; want %d", got, 14*gb)
	}
	if rc := ledgerRow(t, "reset-me"); rc.ChargedBytes != 14*gb {
		t.Errorf("ChargedBytes = %d; want %d", rc.ChargedBytes, 14*gb)
	}
}

// --- delete refund --------------------------------------------------------------------

// The refund returns to the silo, in charged units: consumed (raw) is
// converted at the silo's coefficient read at delete time, and the Phase 2.8
// delete-credit comparison stays in RAW bytes.
func TestRefundDeletedIntoSilo(t *testing.T) {
	setup := func(t *testing.T, credit int64) (*model.User, *model.ResellerSilo) {
		reseller := seedCapsReseller(t, model.ResellerProfile{
			AllowanceBytes: 100 * gb, SpentBytes: 7 * gb, DeleteCreditBytes: credit,
		})
		silo := seedSilo(t, reseller.Id, 1, 100*gb, 2)
		database.GetDB().Model(&model.ResellerSilo{}).Where("id = ?", silo.Id).Update("spent_bytes", 20*gb)
		if err := database.GetDB().Create(&model.ResellerClient{
			Email: "sold", InboundId: 1, UserId: reseller.Id, SiloId: silo.Id, ChargedBytes: 20 * gb,
		}).Error; err != nil {
			t.Fatalf("ledger row: %v", err)
		}
		return reseller, silo
	}

	t.Run("partial refund converts consumed at the coefficient", func(t *testing.T) {
		reseller, silo := setup(t, 0)
		rs := &ResellerService{}
		// Consumed 4 raw GB = 8 units burned; 20 − 8 = 12 units come back.
		if err := rs.RefundDeleted("sold", 4*gb, true); err != nil {
			t.Fatalf("RefundDeleted: %v", err)
		}
		if got := siloSpent(t, silo.Id); got != 8*gb {
			t.Errorf("silo SpentBytes = %d; want %d (the burned units stay)", got, 8*gb)
		}
		if got := capsSpent(t, reseller.Id); got != 7*gb {
			t.Errorf("global SpentBytes = %d; the refund must not land in the wallet", got)
		}
	})

	t.Run("delete credit boundary is judged in raw bytes", func(t *testing.T) {
		_, silo := setup(t, 5*gb)
		rs := &ResellerService{}
		// Consumed exactly the 5 GB credit, in RAW bytes: the FULL 20 units
		// come back even though 5 raw GB is 10 charged units.
		if err := rs.RefundDeleted("sold", 5*gb, true); err != nil {
			t.Fatalf("RefundDeleted: %v", err)
		}
		if got := siloSpent(t, silo.Id); got != 0 {
			t.Errorf("silo SpentBytes = %d; want 0 (full credit at the raw boundary)", got)
		}
	})

	t.Run("one raw byte over the credit refunds charged minus converted consumed", func(t *testing.T) {
		_, silo := setup(t, 5*gb)
		rs := &ResellerService{}
		if err := rs.RefundDeleted("sold", 5*gb+1, true); err != nil {
			t.Fatalf("RefundDeleted: %v", err)
		}
		// Burned: ceil((5GB+1) × 2) = 10GB+2 units stay spent.
		if got := siloSpent(t, silo.Id); got != 10*gb+2 {
			t.Errorf("silo SpentBytes = %d; want %d", got, 10*gb+2)
		}
	})
}

// --- bulk routing -----------------------------------------------------------------------

// A bulk top-up routes each account by its ledger row: the silo account is
// charged in units against the silo, the global account byte-for-byte
// against the wallet, in one batch.
func TestBulkRoutesPerClientSilo(t *testing.T) {
	f := newBulkFixture(t, bulkProfile(100*gb, 5*gb),
		bulkAccount{email: "silo-one", total: 5 * gb, enable: true, owned: true, charged: 10 * gb},
		bulkAccount{email: "global-one", total: 5 * gb, enable: true, owned: true, charged: 5 * gb},
	)
	silo := seedSilo(t, f.reseller.Id, f.inbound.Id, 100*gb, 2)
	database.GetDB().Model(&model.ResellerSilo{}).Where("id = ?", silo.Id).Update("spent_bytes", 10*gb)
	database.GetDB().Model(&model.ResellerClient{}).Where("email = ?", "silo-one").Update("silo_id", silo.Id)

	req := &BulkClientUpdateRequest{
		Op: "addTraffic", AmountBytes: gb,
		Targets: f.targets("silo-one", "global-one"),
	}
	ticket, err := f.rs.PrepareBulk(f.reseller, req)
	if err != nil {
		t.Fatalf("PrepareBulk: %v", err)
	}
	if ticket.DeltaSpent != 3*gb {
		t.Errorf("DeltaSpent = %d; want %d (2 units silo + 1 GB global)", ticket.DeltaSpent, 3*gb)
	}
	if got := siloSpent(t, silo.Id); got != 12*gb {
		t.Errorf("silo SpentBytes = %d; want %d", got, 12*gb)
	}
	if got := f.spent(t); got != 6*gb {
		t.Errorf("global SpentBytes = %d; want %d", got, 6*gb)
	}
	if got := f.charged(t, "silo-one"); got != 12*gb {
		t.Errorf("silo account ChargedBytes = %d; want %d", got, 12*gb)
	}
	if got := f.charged(t, "global-one"); got != 6*gb {
		t.Errorf("global account ChargedBytes = %d; want %d", got, 6*gb)
	}
	// Rollback returns each bucket's part to its own bucket.
	if err := f.rs.RollbackBulk(ticket); err != nil {
		t.Fatalf("RollbackBulk: %v", err)
	}
	if got := siloSpent(t, silo.Id); got != 10*gb {
		t.Errorf("silo SpentBytes after rollback = %d; want %d", got, 10*gb)
	}
	if got := f.spent(t); got != 5*gb {
		t.Errorf("global SpentBytes after rollback = %d; want %d", got, 5*gb)
	}
}

// --- silo management ----------------------------------------------------------------------

type siloAdminFixture struct {
	admin    *model.User
	other    *model.User
	reseller *model.User
	inbound  *model.Inbound
	rs       *ResellerService
}

func newSiloAdminFixture(t *testing.T) *siloAdminFixture {
	t.Helper()
	// seedCapsReseller opens the fresh DB (newInboundDB), so it runs first;
	// the admins are created into that same DB afterwards and the profile's
	// CreatedBy is pointed at the creator.
	reseller := seedCapsReseller(t, model.ResellerProfile{AllowanceBytes: 100 * gb})
	db := database.GetDB()
	admin := &model.User{Username: "silo-admin", Password: "x", Enable: true, Permissions: model.PermManageResellers}
	other := &model.User{Username: "silo-other", Password: "x", Enable: true, Permissions: model.PermManageResellers}
	for _, u := range []*model.User{admin, other} {
		if err := db.Create(u).Error; err != nil {
			t.Fatalf("create admin: %v", err)
		}
	}
	if err := db.Model(&model.ResellerProfile{}).Where("user_id = ?", reseller.Id).
		Update("created_by", admin.Id).Error; err != nil {
		t.Fatalf("set profile creator: %v", err)
	}
	inbound := seedCapsInbound(t, 42105)
	if err := db.Create(&model.InboundAccess{UserId: reseller.Id, InboundId: inbound.Id}).Error; err != nil {
		t.Fatalf("grant inbound to reseller: %v", err)
	}
	return &siloAdminFixture{admin: admin, other: other, reseller: reseller, inbound: inbound, rs: &ResellerService{}}
}

func TestSiloCRUDAndDeleteGuards(t *testing.T) {
	f := newSiloAdminFixture(t)
	spec := SiloSpec{InboundId: f.inbound.Id, AllowanceBytes: 50 * gb, Coefficient: 2}

	silo, err := f.rs.AddSilo(f.admin, f.reseller.Id, spec)
	if err != nil {
		t.Fatalf("AddSilo: %v", err)
	}
	if _, err := f.rs.AddSilo(f.admin, f.reseller.Id, spec); !errors.Is(err, ErrSiloExists) {
		t.Errorf("duplicate AddSilo err = %v; want ErrSiloExists", err)
	}
	if _, err := f.rs.AddSilo(f.admin, f.reseller.Id, SiloSpec{InboundId: 9999, AllowanceBytes: gb, Coefficient: 1}); !errors.Is(err, ErrSiloInbound) {
		t.Errorf("unassigned inbound err = %v; want ErrSiloInbound", err)
	}
	if _, err := f.rs.AddSilo(f.admin, f.reseller.Id, SiloSpec{InboundId: f.inbound.Id, AllowanceBytes: gb, Coefficient: 0}); !errors.Is(err, ErrSiloBadCoefficient) {
		t.Errorf("zero coefficient err = %v; want ErrSiloBadCoefficient", err)
	}

	// An edit moves allowance/coefficient and preserves SpentBytes.
	database.GetDB().Model(&model.ResellerSilo{}).Where("id = ?", silo.Id).Update("spent_bytes", 7*gb)
	if err := f.rs.UpdateSilo(f.admin, silo.Id, SiloSpec{AllowanceBytes: 80 * gb, Coefficient: 3}); err != nil {
		t.Fatalf("UpdateSilo: %v", err)
	}
	var after model.ResellerSilo
	database.GetDB().Model(&model.ResellerSilo{}).Where("id = ?", silo.Id).First(&after)
	if after.AllowanceBytes != 80*gb || after.Coefficient != 3 || after.SpentBytes != 7*gb {
		t.Errorf("silo after edit = %+v; want allowance 80GB, coeff 3, spent preserved at 7GB", after)
	}

	// Deletion is blocked while the bucket holds spent balance...
	if err := f.rs.DeleteSilo(f.admin, silo.Id); !errors.Is(err, ErrSiloInUse) {
		t.Errorf("DeleteSilo with spent err = %v; want ErrSiloInUse", err)
	}
	// ...and while any ledger row references it, even at zero spent.
	database.GetDB().Model(&model.ResellerSilo{}).Where("id = ?", silo.Id).Update("spent_bytes", 0)
	if err := database.GetDB().Create(&model.ResellerClient{
		Email: "refs-silo", InboundId: f.inbound.Id, UserId: f.reseller.Id, SiloId: silo.Id,
	}).Error; err != nil {
		t.Fatalf("ledger ref: %v", err)
	}
	if err := f.rs.DeleteSilo(f.admin, silo.Id); !errors.Is(err, ErrSiloInUse) {
		t.Errorf("DeleteSilo with refs err = %v; want ErrSiloInUse", err)
	}
	database.GetDB().Where("email = ?", "refs-silo").Delete(&model.ResellerClient{})
	if err := f.rs.DeleteSilo(f.admin, silo.Id); err != nil {
		t.Fatalf("DeleteSilo empty: %v", err)
	}

	// The add wrote a silo_change history entry.
	var hist int64
	database.GetDB().Model(&model.ResellerTransaction{}).
		Where("reseller_user_id = ? AND type = ?", f.reseller.Id, ResellerTxSiloChange).Count(&hist)
	if hist == 0 {
		t.Error("no silo_change history entry was written")
	}
}

// IDOR: an admin who did not create this reseller cannot list, add, update
// or delete its silos — each reads as not-found.
func TestSiloManagementIDOR(t *testing.T) {
	f := newSiloAdminFixture(t)
	silo, err := f.rs.AddSilo(f.admin, f.reseller.Id, SiloSpec{InboundId: f.inbound.Id, AllowanceBytes: 50 * gb, Coefficient: 1})
	if err != nil {
		t.Fatalf("AddSilo: %v", err)
	}
	if _, err := f.rs.ListSilos(f.other, f.reseller.Id); !errors.Is(err, ErrResellerNotFound) {
		t.Errorf("other ListSilos err = %v; want ErrResellerNotFound", err)
	}
	if _, err := f.rs.AddSilo(f.other, f.reseller.Id, SiloSpec{InboundId: f.inbound.Id, AllowanceBytes: gb, Coefficient: 1}); !errors.Is(err, ErrResellerNotFound) {
		t.Errorf("other AddSilo err = %v; want ErrResellerNotFound", err)
	}
	if err := f.rs.UpdateSilo(f.other, silo.Id, SiloSpec{AllowanceBytes: gb, Coefficient: 1}); !errors.Is(err, ErrSiloNotFound) {
		t.Errorf("other UpdateSilo err = %v; want ErrSiloNotFound", err)
	}
	if err := f.rs.DeleteSilo(f.other, silo.Id); !errors.Is(err, ErrSiloNotFound) {
		t.Errorf("other DeleteSilo err = %v; want ErrSiloNotFound", err)
	}
	// The creator and a super admin both can.
	if _, err := f.rs.ListSilos(f.admin, f.reseller.Id); err != nil {
		t.Errorf("creator ListSilos: %v", err)
	}
	if _, err := f.rs.ListSilos(&model.User{IsSuperAdmin: true}, f.reseller.Id); err != nil {
		t.Errorf("super ListSilos: %v", err)
	}
}

// BalanceFor carries the per-silo breakdown so the reseller sees where his
// balance sits.
func TestBalanceForIncludesSilos(t *testing.T) {
	reseller := seedCapsReseller(t, model.ResellerProfile{AllowanceBytes: 100 * gb, SpentBytes: 5 * gb})
	inA := seedCapsInbound(t, 42106)
	silo := seedSilo(t, reseller.Id, inA.Id, 40*gb, 2)
	database.GetDB().Model(&model.ResellerSilo{}).Where("id = ?", silo.Id).Update("spent_bytes", 10*gb)

	rs := &ResellerService{}
	bal := rs.BalanceFor(reseller)
	if len(bal.Silos) != 1 {
		t.Fatalf("Balance.Silos = %+v; want one entry", bal.Silos)
	}
	got := bal.Silos[0]
	if got.SiloId != silo.Id || got.InboundId != inA.Id || got.AllowanceBytes != 40*gb ||
		got.SpentBytes != 10*gb || got.AvailableBytes != 30*gb || got.Coefficient != 2 {
		t.Errorf("silo balance = %+v; want id %d, 40/10/30 GB at coeff 2", got, silo.Id)
	}
	if bal.AvailableBytes != 95*gb {
		t.Errorf("global AvailableBytes = %d; the silo must not move the wallet figures", bal.AvailableBytes)
	}
	// The reseller's own read-only list agrees.
	own, err := rs.ListOwnSilos(reseller)
	if err != nil || len(own) != 1 || own[0].Remark != inA.Remark {
		t.Errorf("ListOwnSilos = %+v, %v; want the one silo with its inbound remark", own, err)
	}
}
