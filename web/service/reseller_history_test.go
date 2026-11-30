package service

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// History, low-balance crossing and the usage report, against the shared
// reseller fixture (an admin, a reseller, one shared inbound).

func historyRows(t *testing.T, resellerId int) []model.ResellerTransaction {
	t.Helper()
	var rows []model.ResellerTransaction
	if err := database.GetDB().Model(&model.ResellerTransaction{}).
		Where("reseller_user_id = ?", resellerId).Order("id asc").Find(&rows).Error; err != nil {
		t.Fatalf("load history: %v", err)
	}
	return rows
}

func rowsOfType(rows []model.ResellerTransaction, typ string) []model.ResellerTransaction {
	var out []model.ResellerTransaction
	for _, r := range rows {
		if r.Type == typ {
			out = append(out, r)
		}
	}
	return out
}

// fmtEmail names the n-th synthetic account the crossing test creates (the
// ledger keys ownership on email, so each create needs a fresh one).
func fmtEmail(n int) string {
	return "crossing-client-" + string(rune('a'+n))
}

// A recharge lands in the history with its delta, its actor and the resulting
// allowance; a create is recorded too, by the admin who made the reseller.
func TestHistoryRecordsCreateAndRecharge(t *testing.T) {
	newInboundDB(t)
	db := database.GetDB()
	admin := &model.User{Username: "hist-admin", Password: "x", Enable: true, IsSuperAdmin: true}
	if err := db.Create(admin).Error; err != nil {
		t.Fatalf("create admin: %v", err)
	}
	var svc ResellerService
	user, err := svc.AddReseller(admin, ResellerSpec{
		Username: "hist-reseller", Password: "secret", Enable: true, AllowanceGB: 10,
	})
	if err != nil {
		t.Fatalf("AddReseller: %v", err)
	}
	if err := svc.Recharge(admin, user.Id, 5*oneGB); err != nil {
		t.Fatalf("Recharge: %v", err)
	}
	rows := historyRows(t, user.Id)
	if got := rowsOfType(rows, ResellerTxCreate); len(got) != 1 || got[0].ActorUserId != admin.Id {
		t.Fatalf("create rows = %+v; want one by the admin", got)
	}
	got := rowsOfType(rows, ResellerTxRecharge)
	if len(got) != 1 {
		t.Fatalf("recharge rows = %d; want 1", len(got))
	}
	if got[0].DeltaBytes != 5*oneGB || got[0].ActorUserId != admin.Id {
		t.Errorf("recharge row = %+v; want delta 5GB by admin %d", got[0], admin.Id)
	}
	if !strings.Contains(got[0].Detail, "allowanceBytes") {
		t.Errorf("recharge detail = %q; want the resulting allowance snapshot", got[0].Detail)
	}
}

// A limit change records exactly the fields that moved, old to new; an edit
// that moves no limit records nothing.
func TestHistoryRecordsLimitChangeOnlyWhenLimitsMove(t *testing.T) {
	newInboundDB(t)
	db := database.GetDB()
	admin := &model.User{Username: "lc-admin", Password: "x", Enable: true, IsSuperAdmin: true}
	if err := db.Create(admin).Error; err != nil {
		t.Fatalf("create admin: %v", err)
	}
	var svc ResellerService
	user, err := svc.AddReseller(admin, ResellerSpec{
		Username: "lc-reseller", Password: "secret", Enable: true, MaxClients: 3, LowBalancePercent: 10,
	})
	if err != nil {
		t.Fatalf("AddReseller: %v", err)
	}
	// No limit moves (same spec back): no row.
	if err := svc.UpdateReseller(admin, user.Id, ResellerSpec{
		Username: "lc-reseller", Enable: true, MaxClients: 3, LowBalancePercent: 10,
	}); err != nil {
		t.Fatalf("UpdateReseller (no-op): %v", err)
	}
	if got := rowsOfType(historyRows(t, user.Id), ResellerTxLimitChange); len(got) != 0 {
		t.Fatalf("no-op edit wrote %d limit_change rows; want 0", len(got))
	}
	// MaxClients 3 -> 7 and a new expiry: one row naming both.
	expiry := time.Now().Add(30 * 24 * time.Hour).Unix()
	if err := svc.UpdateReseller(admin, user.Id, ResellerSpec{
		Username: "lc-reseller", Enable: true, MaxClients: 7, ExpireAt: expiry, LowBalancePercent: 10,
	}); err != nil {
		t.Fatalf("UpdateReseller: %v", err)
	}
	got := rowsOfType(historyRows(t, user.Id), ResellerTxLimitChange)
	if len(got) != 1 {
		t.Fatalf("limit_change rows = %d; want 1", len(got))
	}
	var detail struct {
		Changes map[string]struct {
			Old any `json:"old"`
			New any `json:"new"`
		} `json:"changes"`
	}
	if err := json.Unmarshal([]byte(got[0].Detail), &detail); err != nil {
		t.Fatalf("detail is not the changes snapshot: %v (%q)", err, got[0].Detail)
	}
	if c := detail.Changes["maxClients"]; c.Old != float64(3) || c.New != float64(7) {
		t.Errorf("maxClients change = %+v; want 3 -> 7", c)
	}
	if _, ok := detail.Changes["expireAt"]; !ok {
		t.Errorf("expireAt change missing from %+v", detail.Changes)
	}
	if got[0].ActorUserId != admin.Id {
		t.Errorf("actor = %d; want the editing admin %d", got[0].ActorUserId, admin.Id)
	}
}

// A delete is recorded with its mode, and the row survives the reseller.
func TestHistoryRecordsDelete(t *testing.T) {
	fx := newResellerFixture(t, "resellers-client")
	seedResellerProfile(t, fx)
	var svc ResellerService
	super := &model.User{IsSuperAdmin: true}
	if _, err := svc.DeleteReseller(super, fx.reseller.Id, DeleteModeKeep); err != nil {
		t.Fatalf("DeleteReseller: %v", err)
	}
	got := rowsOfType(historyRows(t, fx.reseller.Id), ResellerTxDelete)
	if len(got) != 1 {
		t.Fatalf("delete rows = %d; want 1", len(got))
	}
	if !strings.Contains(got[0].Detail, `"mode":"keep"`) {
		t.Errorf("delete detail = %q; want the keep mode recorded", got[0].Detail)
	}
}

// History is scoped by manageable(): an admin who did not create the reseller
// reads not-found, exactly like the other reseller endpoints; the creator and
// a super admin read it fine.
func TestHistoryScoping(t *testing.T) {
	newInboundDB(t)
	db := database.GetDB()
	creator := &model.User{Username: "h-creator", Password: "x", Enable: true, Permissions: model.PermManageResellers}
	other := &model.User{Username: "h-other", Password: "x", Enable: true, Permissions: model.PermManageResellers}
	for _, u := range []*model.User{creator, other} {
		if err := db.Create(u).Error; err != nil {
			t.Fatalf("create admin: %v", err)
		}
	}
	var svc ResellerService
	user, err := svc.AddReseller(creator, ResellerSpec{Username: "h-reseller", Password: "secret", Enable: true})
	if err != nil {
		t.Fatalf("AddReseller: %v", err)
	}
	if _, err := svc.HistoryFor(other, user.Id); !errors.Is(err, ErrResellerNotFound) {
		t.Fatalf("non-creator HistoryFor err = %v; want ErrResellerNotFound", err)
	}
	rows, err := svc.HistoryFor(creator, user.Id)
	if err != nil {
		t.Fatalf("creator HistoryFor: %v", err)
	}
	if len(rows) != 1 || rows[0].Type != ResellerTxCreate {
		t.Fatalf("creator history = %+v; want the create row", rows)
	}
	if _, err := svc.HistoryFor(&model.User{IsSuperAdmin: true}, user.Id); err != nil {
		t.Fatalf("super HistoryFor: %v", err)
	}
}

// The crossing fires exactly once: charges that keep the balance below the
// threshold do not re-log, and a recharge that lifts it back above re-arms
// it so the next drop logs again.
func TestLowBalanceCrossingLogsOnceAndRearms(t *testing.T) {
	fx := newResellerFixture(t)
	db := database.GetDB()
	// 100 GB allowance, threshold 10%: crossing happens when available < 10 GB.
	if err := db.Create(&model.ResellerProfile{
		UserId: fx.reseller.Id, CreatedBy: fx.admin.Id,
		AllowanceBytes: 100 * oneGB, LowBalancePercent: 10,
	}).Error; err != nil {
		t.Fatalf("seed profile: %v", err)
	}
	var svc ResellerService
	seq := 0
	charge := func(bytes int64) {
		t.Helper()
		seq++
		ticket := ChargeTicket{
			Active: true, UserId: fx.reseller.Id, Email: fmtEmail(seq),
			InboundId: fx.inbound.Id, Create: true,
			Quote: ChargeQuote{DeltaSpent: bytes, NewCharged: bytes},
		}
		if err := svc.reserve(ticket); err != nil {
			t.Fatalf("reserve %d: %v", bytes, err)
		}
	}
	lowRows := func() []model.ResellerTransaction {
		return rowsOfType(historyRows(t, fx.reseller.Id), ResellerTxLowBalance)
	}

	charge(50 * oneGB) // available 50 GB: above
	if n := len(lowRows()); n != 0 {
		t.Fatalf("after above-threshold charge: %d low_balance rows; want 0", n)
	}
	charge(45 * oneGB) // available 5 GB: CROSSING
	if n := len(lowRows()); n != 1 {
		t.Fatalf("after crossing charge: %d low_balance rows; want 1", n)
	}
	// A second account below the threshold: still one row. (A fresh email —
	// the ledger keys ownership on it.)
	ticket := ChargeTicket{
		Active: true, UserId: fx.reseller.Id, Email: "crossing-client-2",
		InboundId: fx.inbound.Id, Create: true,
		Quote: ChargeQuote{DeltaSpent: 1 * oneGB, NewCharged: 1 * oneGB},
	}
	if err := svc.reserve(ticket); err != nil {
		t.Fatalf("reserve below threshold: %v", err)
	}
	if n := len(lowRows()); n != 1 {
		t.Fatalf("after second below-threshold charge: %d rows; want still 1", n)
	}
	// Recharge lifts available back above the threshold (re-arms), then a new
	// charge crosses again: a second row.
	admin := &model.User{Id: fx.admin.Id, Username: fx.admin.Username, IsSuperAdmin: true}
	if err := svc.Recharge(admin, fx.reseller.Id, 50*oneGB); err != nil {
		t.Fatalf("Recharge: %v", err)
	}
	ticket2 := ChargeTicket{
		Active: true, UserId: fx.reseller.Id, Email: "crossing-client-3",
		InboundId: fx.inbound.Id, Create: true,
		Quote: ChargeQuote{DeltaSpent: 45 * oneGB, NewCharged: 45 * oneGB},
	}
	if err := svc.reserve(ticket2); err != nil {
		t.Fatalf("reserve after re-arm: %v", err)
	}
	if n := len(lowRows()); n != 2 {
		t.Fatalf("after re-armed crossing: %d rows; want 2", n)
	}
}

// The usage report counts only the reseller's own clients: another reseller's
// account on the same inbound contributes nothing, and the self path refuses
// non-resellers and serves only the caller's own figures.
func TestUsageReportScopesToOwnedClients(t *testing.T) {
	fx := newResellerFixture(t, "resellers-client")
	seedResellerProfile(t, fx)
	db := database.GetDB()

	// The other reseller, owning "admins-client" on the same inbound.
	other := &model.User{Username: "other-reseller", Password: "x", Enable: true, IsReseller: true}
	if err := db.Create(other).Error; err != nil {
		t.Fatalf("create other reseller: %v", err)
	}
	if err := db.Create(&model.ResellerProfile{UserId: other.Id, CreatedBy: fx.admin.Id}).Error; err != nil {
		t.Fatalf("other profile: %v", err)
	}
	if err := db.Create(&model.ResellerClient{
		Email: "admins-client", InboundId: fx.inbound.Id, UserId: other.Id, ChargedBytes: 1,
	}).Error; err != nil {
		t.Fatalf("other ownership: %v", err)
	}
	// Distinct usage figures so a leak is visible in the numbers.
	if err := db.Model(&xray.ClientTraffic{}).Where("email = ?", "resellers-client").
		Updates(map[string]any{"up": 100, "down": 200, "all_time": 300}).Error; err != nil {
		t.Fatalf("seed own traffic: %v", err)
	}
	if err := db.Model(&xray.ClientTraffic{}).Where("email = ?", "admins-client").
		Updates(map[string]any{"up": 9000, "down": 9000, "all_time": 18000}).Error; err != nil {
		t.Fatalf("seed other traffic: %v", err)
	}
	// Accounts-layer memberships for both, so the per-inbound split has rows.
	for _, email := range []string{"resellers-client", "admins-client"} {
		acct := &model.Account{Email: email, Enable: true}
		if err := db.Create(acct).Error; err != nil {
			t.Fatalf("create account %s: %v", email, err)
		}
		share := map[string]int64{"resellers-client": 300, "admins-client": 18000}[email]
		if err := db.Create(&model.AccountInbound{
			AccountId: acct.Id, InboundId: fx.inbound.Id, Up: share / 3, Down: share / 3, AllTime: share,
		}).Error; err != nil {
			t.Fatalf("create membership %s: %v", email, err)
		}
	}

	var svc ResellerService
	super := &model.User{IsSuperAdmin: true}
	report, err := svc.UsageReportFor(super, fx.reseller.Id)
	if err != nil {
		t.Fatalf("UsageReportFor: %v", err)
	}
	if report.TotalUp != 100 || report.TotalDown != 200 || report.TotalAllTime != 300 {
		t.Errorf("totals = %d/%d/%d; want only the reseller's own 100/200/300",
			report.TotalUp, report.TotalDown, report.TotalAllTime)
	}
	if report.ClientCount != 1 {
		t.Errorf("clientCount = %d; want 1", report.ClientCount)
	}
	if len(report.PerInbound) != 1 || report.PerInbound[0].InboundId != fx.inbound.Id ||
		report.PerInbound[0].AllTime != 300 || report.PerInbound[0].Clients != 1 {
		t.Errorf("perInbound = %+v; want the one inbound with allTime 300, 1 client", report.PerInbound)
	}

	// Self path: the reseller gets his own report; an admin (not a reseller)
	// is refused; the OTHER reseller's self report shows only his figures.
	self, err := svc.UsageReportSelf(fx.reseller)
	if err != nil {
		t.Fatalf("UsageReportSelf: %v", err)
	}
	if self.TotalAllTime != 300 {
		t.Errorf("self totalAllTime = %d; want 300", self.TotalAllTime)
	}
	if _, err := svc.UsageReportSelf(fx.admin); !errors.Is(err, ErrNotAReseller) {
		t.Errorf("admin UsageReportSelf err = %v; want ErrNotAReseller", err)
	}
	otherSelf, err := svc.UsageReportSelf(other)
	if err != nil {
		t.Fatalf("other UsageReportSelf: %v", err)
	}
	if otherSelf.TotalAllTime != 18000 {
		t.Errorf("other self totalAllTime = %d; want his own 18000", otherSelf.TotalAllTime)
	}
	// Admin path scoping: a non-creator admin gets not-found.
	stranger := &model.User{Id: 9999, Username: "stranger", Permissions: model.PermManageResellers}
	if _, err := svc.UsageReportFor(stranger, fx.reseller.Id); !errors.Is(err, ErrResellerNotFound) {
		t.Errorf("non-creator UsageReportFor err = %v; want ErrResellerNotFound", err)
	}
}

// The daily snapshot writes today's cumulative row and the report diffs it:
// the first recorded day has no predecessor, so its usage is -1 (unknown),
// never an invented number.
func TestDailySnapshotAndReportDiff(t *testing.T) {
	fx := newResellerFixture(t, "resellers-client")
	seedResellerProfile(t, fx)
	db := database.GetDB()
	if err := db.Model(&xray.ClientTraffic{}).Where("email = ?", "resellers-client").
		Update("all_time", 5000).Error; err != nil {
		t.Fatalf("seed traffic: %v", err)
	}
	var svc ResellerService
	svc.SnapshotDailyUsage()
	// A second snapshot the same day refreshes the row, never duplicates it.
	if err := db.Model(&xray.ClientTraffic{}).Where("email = ?", "resellers-client").
		Update("all_time", 7000).Error; err != nil {
		t.Fatalf("bump traffic: %v", err)
	}
	svc.SnapshotDailyUsage()
	var rows []model.ResellerDailyUsage
	if err := db.Where("reseller_user_id = ?", fx.reseller.Id).Find(&rows).Error; err != nil {
		t.Fatalf("load snapshots: %v", err)
	}
	if len(rows) != 1 || rows[0].AllTimeBytes != 7000 {
		t.Fatalf("snapshots = %+v; want one row at 7000", rows)
	}
	report, err := svc.UsageReportSelf(fx.reseller)
	if err != nil {
		t.Fatalf("UsageReportSelf: %v", err)
	}
	if !report.HasDaily || len(report.Daily) != 1 {
		t.Fatalf("daily = %+v (hasDaily %v); want one point", report.Daily, report.HasDaily)
	}
	if report.Daily[0].UsedBytes != -1 {
		t.Errorf("first day UsedBytes = %d; want -1 (no predecessor to diff)", report.Daily[0].UsedBytes)
	}
	// Yesterday's snapshot at 4000 makes today diff to 3000.
	yesterday := startOfDay(time.Now()).AddDate(0, 0, -1).Unix()
	if err := db.Create(&model.ResellerDailyUsage{
		ResellerUserId: fx.reseller.Id, Day: yesterday, AllTimeBytes: 4000,
	}).Error; err != nil {
		t.Fatalf("seed yesterday: %v", err)
	}
	report, err = svc.UsageReportSelf(fx.reseller)
	if err != nil {
		t.Fatalf("UsageReportSelf 2: %v", err)
	}
	if len(report.Daily) != 2 || report.Daily[1].UsedBytes != 3000 {
		t.Errorf("daily = %+v; want today's usage diffed to 3000", report.Daily)
	}
}
