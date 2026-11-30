package service

import (
	"errors"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// Sales dashboard (phase 2.9). The properties under test: the sales windows
// are the server-local today / this-month boundaries over the SAME sale rows
// the phase 2.7 report counts, "active customer" is the panel's own
// enabled + unexpired + unexhausted test, scoping forces a reseller to
// themselves and holds admins to manageable(), pricing-off money stays 0
// while GB still counts, and the subtree block folds direct subs in.

func seedDashboardReseller(t *testing.T, username string, createdBy int, profile model.ResellerProfile) *model.User {
	t.Helper()
	db := database.GetDB()
	user := &model.User{Username: username, Password: "x", Enable: true, IsReseller: true}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create reseller %s: %v", username, err)
	}
	profile.UserId = user.Id
	profile.CreatedBy = createdBy
	if err := db.Create(&profile).Error; err != nil {
		t.Fatalf("create profile %s: %v", username, err)
	}
	return user
}

func insertTx(t *testing.T, resellerId, actorId int, typ string, at time.Time, deltaBytes int64, money float64, kind string) {
	t.Helper()
	detail := ""
	if kind != "" {
		detail = detailJSON(map[string]any{"kind": kind, "chargedBytes": deltaBytes})
	}
	row := &model.ResellerTransaction{
		ResellerUserId: resellerId, ActorUserId: actorId, Type: typ,
		DeltaBytes: deltaBytes, MoneyAmount: money, Detail: detail,
		CreatedAt: at.Unix(),
	}
	if err := database.GetDB().Create(row).Error; err != nil {
		t.Fatalf("insert tx: %v", err)
	}
}

// The window boundaries: a sale at local midnight today counts today, one a
// second before it does not; a sale on the 1st counts this month, one a
// second before the 1st does not. Rows are placed relative to the computed
// boundaries, so the test is exact on any day it runs — including the 1st,
// where "earlier this month but not today" has no instant to live at and
// that leg is skipped rather than faked.
func TestDashboardSalesWindows(t *testing.T) {
	newInboundDB(t)
	db := database.GetDB()
	admin := &model.User{Username: "dash-admin", Password: "x", Enable: true, IsSuperAdmin: true}
	if err := db.Create(admin).Error; err != nil {
		t.Fatalf("create admin: %v", err)
	}
	reseller := seedDashboardReseller(t, "dash-reseller", admin.Id, model.ResellerProfile{
		AllowanceBytes: 100 * oneGB, PricingEnabled: true, PricePerGB: 3,
	})
	other := seedDashboardReseller(t, "dash-other", admin.Id, model.ResellerProfile{AllowanceBytes: 100 * oneGB})

	now := time.Now()
	todayStart := startOfDay(now)
	monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location())

	// Today: a create (10 GB / 30) and a topup (5 GB / 15).
	insertTx(t, reseller.Id, reseller.Id, ResellerTxSale, todayStart, 10*oneGB, 30, SaleKindCreate)
	insertTx(t, reseller.Id, reseller.Id, ResellerTxSale, now, 5*oneGB, 15, SaleKindTopup)
	// One second before today: in this month only when today is not the 1st.
	insertTx(t, reseller.Id, reseller.Id, ResellerTxSale, todayStart.Add(-time.Second), 20*oneGB, 60, SaleKindCreate)
	// One second before the month: in neither window.
	insertTx(t, reseller.Id, reseller.Id, ResellerTxSale, monthStart.Add(-time.Second), 40*oneGB, 120, SaleKindCreate)
	// Noise that must never count as a sale: a recharge row today, and
	// another reseller's sale today.
	insertTx(t, reseller.Id, admin.Id, ResellerTxRecharge, now, 50*oneGB, 0, "")
	insertTx(t, other.Id, other.Id, ResellerTxSale, now, 99*oneGB, 99, SaleKindCreate)

	var svc ResellerService
	dash, err := svc.ResellerDashboardFor(reseller, reseller.Id)
	if err != nil {
		t.Fatalf("ResellerDashboardFor: %v", err)
	}
	if dash.SalesToday.AccountsCreated != 1 || dash.SalesToday.ChargedBytes != 15*oneGB {
		t.Errorf("today = %+v; want 1 account, 15 GB", dash.SalesToday)
	}
	approxMoney(t, dash.SalesToday.GBSold, 15, "today GBSold")
	approxMoney(t, dash.SalesToday.MoneyTotal, 45, "today MoneyTotal")

	wantMonthAccounts, wantMonthBytes, wantMonthMoney := int64(1), int64(15*oneGB), float64(45)
	if now.Day() > 1 {
		// The pre-midnight sale sits on an earlier day of THIS month.
		wantMonthAccounts, wantMonthBytes, wantMonthMoney = 2, 35*oneGB, 105
	}
	if dash.SalesMonth.AccountsCreated != wantMonthAccounts || dash.SalesMonth.ChargedBytes != wantMonthBytes {
		t.Errorf("month = %+v; want %d accounts, %d bytes", dash.SalesMonth, wantMonthAccounts, wantMonthBytes)
	}
	approxMoney(t, dash.SalesMonth.MoneyTotal, wantMonthMoney, "month MoneyTotal")

	// Recent transactions: newest first, capped at 10, this reseller only.
	if len(dash.RecentTransactions) != 5 {
		t.Fatalf("recent = %d rows; want the reseller's 5", len(dash.RecentTransactions))
	}
	if dash.RecentTransactions[0].Type != ResellerTxRecharge {
		t.Errorf("newest recent row type = %q; want recharge (inserted last at now)", dash.RecentTransactions[0].Type)
	}
	// Wallet passthrough: BalanceFor's figures, pricing on.
	if !dash.Wallet.IsReseller || !dash.Wallet.PricingEnabled || dash.Wallet.AllowanceBytes != 100*oneGB {
		t.Errorf("wallet = %+v; want the priced 100 GB wallet", dash.Wallet)
	}
	if dash.Subtree != nil {
		t.Errorf("subtree = %+v; want nil for a reseller with no subs", dash.Subtree)
	}
}

// Pricing off: sales still count in accounts and GB, money is 0 everywhere —
// the dashboard must not invent a money figure the ledger never snapshotted.
func TestDashboardPricingOffMoneyZeros(t *testing.T) {
	newInboundDB(t)
	db := database.GetDB()
	admin := &model.User{Username: "dash-off-admin", Password: "x", Enable: true, IsSuperAdmin: true}
	if err := db.Create(admin).Error; err != nil {
		t.Fatalf("create admin: %v", err)
	}
	reseller := seedDashboardReseller(t, "dash-off", admin.Id, model.ResellerProfile{
		AllowanceBytes: 100 * oneGB, PricingEnabled: false, PricePerGB: 3,
	})
	insertTx(t, reseller.Id, reseller.Id, ResellerTxSale, time.Now(), 10*oneGB, 0, SaleKindCreate)

	var svc ResellerService
	dash, err := svc.ResellerDashboardFor(reseller, reseller.Id)
	if err != nil {
		t.Fatalf("ResellerDashboardFor: %v", err)
	}
	if dash.SalesToday.AccountsCreated != 1 {
		t.Errorf("today accounts = %d; want 1", dash.SalesToday.AccountsCreated)
	}
	approxMoney(t, dash.SalesToday.GBSold, 10, "today GBSold (pricing off)")
	approxMoney(t, dash.SalesToday.MoneyTotal, 0, "today MoneyTotal (pricing off)")
	approxMoney(t, dash.Wallet.AvailableMoney, 0, "wallet AvailableMoney (pricing off)")
	if dash.Wallet.PricingEnabled {
		t.Errorf("wallet PricingEnabled = true; want false")
	}
}

// The active-customer definition, one case per leg: disabled in settings,
// expired, traffic-exhausted — plus the healthy, unlimited and
// no-traffic-row cases that must count.
func TestDashboardActiveCustomers(t *testing.T) {
	newInboundDB(t)
	db := database.GetDB()
	admin := &model.User{Username: "dash-cust-admin", Password: "x", Enable: true, IsSuperAdmin: true}
	if err := db.Create(admin).Error; err != nil {
		t.Fatalf("create admin: %v", err)
	}
	reseller := seedDashboardReseller(t, "dash-cust", admin.Id, model.ResellerProfile{AllowanceBytes: 100 * oneGB})

	mk := func(email string, enable bool) map[string]any {
		return map[string]any{"id": "uuid-" + email, "email": email, "password": "pw", "enable": enable}
	}
	inbound := &model.Inbound{
		UserId: admin.Id, Tag: "inbound-44001", Port: 44001, Protocol: model.VLESS, Enable: true,
		Settings: clientSettings(
			mk("healthy@x", true), mk("disabled@x", false), mk("expired@x", true),
			mk("exhausted@x", true), mk("unlimited@x", true), mk("notraffic@x", true),
		),
	}
	if err := db.Create(inbound).Error; err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	nowMs := time.Now().UnixMilli()
	traffics := []xray.ClientTraffic{
		{InboundId: inbound.Id, Email: "healthy@x", Enable: true, Total: 10 * oneGB, Up: oneGB, ExpiryTime: nowMs + dayMillis},
		{InboundId: inbound.Id, Email: "disabled@x", Enable: false, Total: 10 * oneGB},
		{InboundId: inbound.Id, Email: "expired@x", Enable: true, Total: 10 * oneGB, ExpiryTime: nowMs - 1000},
		{InboundId: inbound.Id, Email: "exhausted@x", Enable: true, Total: 5 * oneGB, Up: 2 * oneGB, Down: 3 * oneGB},
		{InboundId: inbound.Id, Email: "unlimited@x", Enable: true, Total: 0, ExpiryTime: 0},
		// notraffic@x deliberately has NO row: enabled and unprovable
		// otherwise counts as active (see customerCounts).
	}
	for i := range traffics {
		if err := db.Create(&traffics[i]).Error; err != nil {
			t.Fatalf("create traffic %s: %v", traffics[i].Email, err)
		}
	}
	for _, email := range []string{"healthy@x", "disabled@x", "expired@x", "exhausted@x", "unlimited@x", "notraffic@x"} {
		if err := db.Create(&model.ResellerClient{UserId: reseller.Id, Email: email, InboundId: inbound.Id}).Error; err != nil {
			t.Fatalf("create ledger row %s: %v", email, err)
		}
	}

	var svc ResellerService
	dash, err := svc.ResellerDashboardFor(reseller, reseller.Id)
	if err != nil {
		t.Fatalf("ResellerDashboardFor: %v", err)
	}
	if dash.TotalCustomers != 6 {
		t.Errorf("total customers = %d; want 6", dash.TotalCustomers)
	}
	if dash.ActiveCustomers != 3 {
		t.Errorf("active customers = %d; want 3 (healthy, unlimited, notraffic)", dash.ActiveCustomers)
	}
}

// Scoping: a reseller asking for someone else's dashboard gets their OWN; an
// admin without PermManageResellers gets not-found even for a reseller they
// created; a non-creator admin with the permission gets not-found; the
// creator and a super admin get through.
func TestDashboardScoping(t *testing.T) {
	newInboundDB(t)
	db := database.GetDB()
	creator := &model.User{Username: "dash-creator", Password: "x", Enable: true, Permissions: model.PermManageResellers}
	other := &model.User{Username: "dash-other-admin", Password: "x", Enable: true, Permissions: model.PermManageResellers}
	noPerm := &model.User{Username: "dash-noperm", Password: "x", Enable: true}
	super := &model.User{Username: "dash-super", Password: "x", Enable: true, IsSuperAdmin: true}
	for _, u := range []*model.User{creator, other, noPerm, super} {
		if err := db.Create(u).Error; err != nil {
			t.Fatalf("create admin %s: %v", u.Username, err)
		}
	}
	reseller := seedDashboardReseller(t, "dash-scoped", creator.Id, model.ResellerProfile{AllowanceBytes: 10 * oneGB})
	stranger := seedDashboardReseller(t, "dash-stranger", other.Id, model.ResellerProfile{AllowanceBytes: 10 * oneGB})
	// noPerm created this one, but holds no permission bit: still refused.
	orphan := seedDashboardReseller(t, "dash-orphan", noPerm.Id, model.ResellerProfile{AllowanceBytes: 10 * oneGB})

	var svc ResellerService

	// Reseller caller: the id is ignored, forced to self — even a REAL other
	// reseller's id returns the caller's own dashboard.
	dash, err := svc.ResellerDashboardFor(reseller, stranger.Id)
	if err != nil {
		t.Fatalf("reseller self dashboard: %v", err)
	}
	if dash.ResellerUserId != reseller.Id || dash.Username != reseller.Username {
		t.Errorf("reseller dashboard = %d/%s; want forced self %d/%s", dash.ResellerUserId, dash.Username, reseller.Id, reseller.Username)
	}

	if _, err := svc.ResellerDashboardFor(other, reseller.Id); !errors.Is(err, ErrResellerNotFound) {
		t.Errorf("non-creator admin err = %v; want ErrResellerNotFound", err)
	}
	if _, err := svc.ResellerDashboardFor(noPerm, orphan.Id); !errors.Is(err, ErrResellerNotFound) {
		t.Errorf("no-permission admin err = %v; want ErrResellerNotFound", err)
	}
	if _, err := svc.ResellerDashboardFor(creator, reseller.Id); err != nil {
		t.Errorf("creator dashboard: %v", err)
	}
	if _, err := svc.ResellerDashboardFor(super, stranger.Id); err != nil {
		t.Errorf("super dashboard: %v", err)
	}
	if _, err := svc.ResellerDashboardFor(nil, reseller.Id); !errors.Is(err, ErrResellerNotFound) {
		t.Errorf("nil caller err = %v; want ErrResellerNotFound", err)
	}
}

// The subtree block: present only with subs, and its sales windows fold the
// sub's sales in with the parent's own.
func TestDashboardSubtreeBlock(t *testing.T) {
	fx := newSubTreeFixture(t, model.ResellerProfile{
		AllowanceBytes: 500 * oneGB, AllowSubResellers: true, PricingEnabled: true, PricePerGB: 2,
	})
	sub := fx.makeSub(t, "dash-sub", 100*oneGB)

	now := time.Now()
	insertTx(t, fx.parent.Id, fx.parent.Id, ResellerTxSale, now, 10*oneGB, 20, SaleKindCreate)
	insertTx(t, sub.Id, sub.Id, ResellerTxSale, now, 30*oneGB, 60, SaleKindCreate)
	insertTx(t, sub.Id, sub.Id, ResellerTxSale, startOfDay(now).Add(-time.Second), 5*oneGB, 10, SaleKindTopup)

	dash, err := fx.rs.ResellerDashboardFor(fx.parent, fx.parent.Id)
	if err != nil {
		t.Fatalf("ResellerDashboardFor: %v", err)
	}
	if dash.Subtree == nil {
		t.Fatalf("subtree = nil; want the block for a parent with a sub")
	}
	if dash.Subtree.Totals.SubCount != 1 {
		t.Errorf("subtree subCount = %d; want 1", dash.Subtree.Totals.SubCount)
	}
	// Today: parent 10 GB + sub 30 GB; the sub's pre-midnight topup is not
	// today's, whichever side of a month boundary it lands on.
	if dash.Subtree.SalesToday.AccountsCreated != 2 || dash.Subtree.SalesToday.ChargedBytes != 40*oneGB {
		t.Errorf("subtree today = %+v; want 2 accounts, 40 GB", dash.Subtree.SalesToday)
	}
	approxMoney(t, dash.Subtree.SalesToday.MoneyTotal, 80, "subtree today money")
	// The parent's OWN figures stay their own: the sub's sales never leak
	// into the self windows.
	if dash.SalesToday.ChargedBytes != 10*oneGB || dash.SalesToday.AccountsCreated != 1 {
		t.Errorf("self today = %+v; want 1 account, 10 GB", dash.SalesToday)
	}
	// Wallet aggregate: parent (500 allowance, 100 carved out as spent) +
	// sub (100 allowance) = 600 allowance / 100 spent.
	if dash.Subtree.Totals.AllowanceBytes != 600*oneGB || dash.Subtree.Totals.SpentBytes != 100*oneGB {
		t.Errorf("subtree totals = %+v; want 600 GB allowance, 100 GB spent", dash.Subtree.Totals)
	}
}
