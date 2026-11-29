package service

import (
	"errors"
	"math"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Money/pricing layer (phase 2.7). The properties under test are the hard
// rule and its consequences: bytes remain the only ledger (a priced sale
// moves SpentBytes exactly as an unpriced one), money is snapshotted at
// charge time from the pricing then in force, a wallet recharge is not a
// sale, and the sales report is scoped exactly like every other reseller
// surface.

func saleRows(t *testing.T, resellerId int) []model.ResellerTransaction {
	t.Helper()
	return rowsOfType(historyRows(t, resellerId), ResellerTxSale)
}

func approxMoney(t *testing.T, got, want float64, what string) {
	t.Helper()
	if math.Abs(got-want) > 1e-9 {
		t.Errorf("%s = %v; want %v", what, got, want)
	}
}

// The pure pricing math: per-GB is GB (the panel's oneGB) × PricePerGB, a
// priced template's flat price overrides it, and pricing off — or no price
// anywhere — snapshots zero.
func TestMoneyForChargeMath(t *testing.T) {
	priced := model.ResellerProfile{PricingEnabled: true, PricePerGB: 2.5}
	approxMoney(t, moneyForCharge(priced, 10*oneGB, 0), 25, "10 GB at 2.5/GB")
	approxMoney(t, moneyForCharge(priced, 10*oneGB, 99), 99, "template price overrides per-GB")
	approxMoney(t, moneyForCharge(priced, oneGB/2, 0), 1.25, "half a GB at 2.5/GB")

	off := model.ResellerProfile{PricingEnabled: false, PricePerGB: 2.5}
	approxMoney(t, moneyForCharge(off, 10*oneGB, 99), 0, "pricing disabled")
	unpriced := model.ResellerProfile{PricingEnabled: true, PricePerGB: 0}
	approxMoney(t, moneyForCharge(unpriced, 10*oneGB, 0), 0, "enabled but no price")
	approxMoney(t, moneyForCharge(priced, 0, 0), 0, "no bytes")
	approxMoney(t, moneyForCharge(priced, -oneGB, 0), 0, "negative bytes")
}

// A priced create snapshots GB × PricePerGB on a sale row, counts as an
// account created, and moves the byte wallet exactly as an unpriced create.
func TestSaleSnapshotOnCreatePerGB(t *testing.T) {
	_, reseller, _ := seedTemplateWorld(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, PricingEnabled: true, PricePerGB: 3,
	}, false)
	rs := &ResellerService{}
	data := templateCreateBody(t, "priced-create", 1, 0, 10*gb, 0)
	if _, err := rs.PrepareClientCreate(reseller, data); err != nil {
		t.Fatalf("PrepareClientCreate: %v", err)
	}
	if spent := templateSpent(t, reseller.Id); spent != 10*gb {
		t.Errorf("SpentBytes = %d; want %d (pricing must not alter the byte charge)", spent, 10*gb)
	}
	sales := saleRows(t, reseller.Id)
	if len(sales) != 1 {
		t.Fatalf("sale rows = %d; want 1", len(sales))
	}
	approxMoney(t, sales[0].MoneyAmount, 30, "create MoneyAmount")
	if sales[0].DeltaBytes != 10*gb {
		t.Errorf("sale DeltaBytes = %d; want the charged %d", sales[0].DeltaBytes, 10*gb)
	}
	report, err := rs.SalesReportSelf(reseller, 0, 0)
	if err != nil {
		t.Fatalf("SalesReportSelf: %v", err)
	}
	if report.AccountsCreated != 1 || report.ChargedBytes != 10*gb {
		t.Errorf("report = %+v; want 1 account, %d bytes", report, 10*gb)
	}
	approxMoney(t, report.MoneyTotal, 30, "report MoneyTotal")
	approxMoney(t, report.GBSold, 10, "report GBSold")
}

// A priced template's flat price wins over per-GB: the same 10 GB template
// at per-GB 3 would snapshot 30, but its Price of 42 is the sale's money.
func TestSaleSnapshotTemplatePriceOverridesPerGB(t *testing.T) {
	super, reseller, tpl := seedTemplateWorld(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, PricingEnabled: true, PricePerGB: 3,
	}, true)
	rs := &ResellerService{}
	if err := rs.UpdateTemplate(super, tpl.Id, TemplateSpec{
		Name: tpl.Name, TotalGB: tpl.TotalGB, DurationDays: 30, Price: 42, InboundIds: []int{1},
	}); err != nil {
		t.Fatalf("UpdateTemplate: %v", err)
	}
	// The price also round-trips through the template view the UI reads.
	views, err := rs.GetTemplates(super)
	if err != nil || len(views) != 1 || views[0].Price != 42 {
		t.Fatalf("GetTemplates = %+v, %v; want the priced template", views, err)
	}
	data := templateCreateBody(t, "priced-template", 1, tpl.Id, 999*gb, 0)
	if _, err := rs.PrepareClientCreate(reseller, data); err != nil {
		t.Fatalf("PrepareClientCreate: %v", err)
	}
	sales := saleRows(t, reseller.Id)
	if len(sales) != 1 {
		t.Fatalf("sale rows = %d; want 1", len(sales))
	}
	approxMoney(t, sales[0].MoneyAmount, 42, "template-priced MoneyAmount")
}

// Pricing disabled: the sale still happens in bytes and is recorded, but its
// money is always 0, the report totals 0 money, and BalanceFor carries no
// money equivalents.
func TestPricingDisabledSaleHasZeroMoney(t *testing.T) {
	_, reseller, _ := seedTemplateWorld(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, PricingEnabled: false, PricePerGB: 3,
	}, false)
	rs := &ResellerService{}
	data := templateCreateBody(t, "unpriced-create", 1, 0, 10*gb, 0)
	if _, err := rs.PrepareClientCreate(reseller, data); err != nil {
		t.Fatalf("PrepareClientCreate: %v", err)
	}
	sales := saleRows(t, reseller.Id)
	if len(sales) != 1 || sales[0].MoneyAmount != 0 {
		t.Fatalf("sales = %+v; want one row with MoneyAmount 0", sales)
	}
	report, err := rs.SalesReportSelf(reseller, 0, 0)
	if err != nil {
		t.Fatalf("SalesReportSelf: %v", err)
	}
	approxMoney(t, report.MoneyTotal, 0, "disabled report MoneyTotal")
	bal := rs.BalanceFor(reseller)
	if bal.PricingEnabled || bal.AllowanceMoney != 0 || bal.SpentMoney != 0 || bal.AvailableMoney != 0 {
		t.Errorf("BalanceFor = %+v; want pricing off and zero money equivalents", bal)
	}
}

// BalanceFor money equivalents are the byte figures at PricePerGB, and the
// reseller view (the admin list) carries the same figures.
func TestBalanceAndViewMoneyEquivalents(t *testing.T) {
	_, reseller, _ := seedTemplateWorld(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, SpentBytes: 25 * gb, PricingEnabled: true, PricePerGB: 2,
	}, false)
	rs := &ResellerService{}
	bal := rs.BalanceFor(reseller)
	approxMoney(t, bal.AllowanceMoney, 200, "allowance money")
	approxMoney(t, bal.SpentMoney, 50, "spent money")
	approxMoney(t, bal.AvailableMoney, 150, "available money")

	super := &model.User{IsSuperAdmin: true}
	views, err := rs.GetResellers(super)
	if err != nil || len(views) != 1 {
		t.Fatalf("GetResellers = %+v, %v", views, err)
	}
	if !views[0].PricingEnabled || views[0].PricePerGB != 2 {
		t.Errorf("view pricing = %v/%v; want on at 2", views[0].PricingEnabled, views[0].PricePerGB)
	}
	approxMoney(t, views[0].AvailableMoney, 150, "view available money")
}

// A top-up is a sale of its delta only, and a deduct sells nothing.
func TestSaleSnapshotOnTopupAndNotOnDeduct(t *testing.T) {
	profile := model.ResellerProfile{
		AllowanceBytes: 100 * gb, SpentBytes: 5 * gb,
		PricingEnabled: true, PricePerGB: 2,
	}
	f := newMembershipFixture(t, profile, 5*gb)
	data := &model.Inbound{
		Id:       f.away.Id,
		Protocol: model.VMESS,
		Settings: `{"clients":[{"id":"uuid-sold-one","email":"sold-one","enable":true,"totalGB":8589934592}]}`,
	}
	if _, err := f.rs.PrepareClientUpdate(f.reseller, data, "uuid-sold-one"); err != nil {
		t.Fatalf("PrepareClientUpdate (top-up): %v", err)
	}
	sales := saleRows(t, f.reseller.Id)
	if len(sales) != 1 {
		t.Fatalf("sale rows after top-up = %d; want 1", len(sales))
	}
	if sales[0].DeltaBytes != 3*gb {
		t.Errorf("top-up DeltaBytes = %d; want the %d delta", sales[0].DeltaBytes, 3*gb)
	}
	approxMoney(t, sales[0].MoneyAmount, 6, "top-up MoneyAmount")

	// A deduct back down refunds bytes; it is not a sale and writes no row.
	data2 := &model.Inbound{
		Id:       f.away.Id,
		Protocol: model.VMESS,
		Settings: `{"clients":[{"id":"uuid-sold-one","email":"sold-one","enable":true,"totalGB":5368709120}]}`,
	}
	if _, err := f.rs.PrepareClientUpdate(f.reseller, data2, "uuid-sold-one"); err != nil {
		t.Fatalf("PrepareClientUpdate (deduct): %v", err)
	}
	if got := saleRows(t, f.reseller.Id); len(got) != 1 {
		t.Errorf("sale rows after deduct = %d; want still 1", len(got))
	}
}

// A bulk addTraffic batch snapshots one sale per topped-up account.
func TestSaleSnapshotOnBulkTopup(t *testing.T) {
	profile := bulkProfile(100*gb, 0)
	profile.PricingEnabled = true
	profile.PricePerGB = 1.5
	f := newBulkFixture(t, profile,
		bulkAccount{email: "sold-one", total: gb, enable: true, owned: true, charged: gb},
		bulkAccount{email: "sold-two", total: gb, enable: true, owned: true, charged: gb},
	)
	req := &BulkClientUpdateRequest{
		Op: "addTraffic", AmountBytes: 2 * gb,
		Targets: f.targets("sold-one", "sold-two"),
	}
	ticket, err := f.rs.PrepareBulk(f.reseller, req)
	if err != nil {
		t.Fatalf("PrepareBulk: %v", err)
	}
	if len(ticket.SaleTxIds) != 2 {
		t.Errorf("SaleTxIds = %v; want one per account", ticket.SaleTxIds)
	}
	sales := saleRows(t, f.reseller.Id)
	if len(sales) != 2 {
		t.Fatalf("sale rows = %d; want 2", len(sales))
	}
	for _, s := range sales {
		approxMoney(t, s.MoneyAmount, 3, "bulk sale MoneyAmount")
		if s.DeltaBytes != 2*gb {
			t.Errorf("bulk sale DeltaBytes = %d; want %d", s.DeltaBytes, 2*gb)
		}
	}
	// Rolling the batch back removes its sale rows with its charges.
	if err := f.rs.RollbackBulk(ticket); err != nil {
		t.Fatalf("RollbackBulk: %v", err)
	}
	if got := saleRows(t, f.reseller.Id); len(got) != 0 {
		t.Errorf("sale rows after rollback = %d; want 0", len(got))
	}
}

// A rolled-back single charge removes its sale row too.
func TestRollbackRemovesSaleRow(t *testing.T) {
	_, reseller, _ := seedTemplateWorld(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, PricingEnabled: true, PricePerGB: 3,
	}, false)
	rs := &ResellerService{}
	data := templateCreateBody(t, "rolled-back", 1, 0, 10*gb, 0)
	ticket, err := rs.PrepareClientCreate(reseller, data)
	if err != nil {
		t.Fatalf("PrepareClientCreate: %v", err)
	}
	if ticket.SaleTxId <= 0 {
		t.Fatalf("SaleTxId = %d; want the recorded sale row", ticket.SaleTxId)
	}
	if err := rs.Rollback(ticket); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if got := saleRows(t, reseller.Id); len(got) != 0 {
		t.Errorf("sale rows after rollback = %d; want 0", len(got))
	}
	if spent := templateSpent(t, reseller.Id); spent != 0 {
		t.Errorf("SpentBytes after rollback = %d; want 0", spent)
	}
}

// Recharging the wallet is stocking the shelf, not a sale off it: the
// recharge row carries no money and the sales report stays empty.
func TestRechargeIsNotASale(t *testing.T) {
	newInboundDB(t)
	db := database.GetDB()
	admin := &model.User{Username: "money-admin", Password: "x", Enable: true, IsSuperAdmin: true}
	if err := db.Create(admin).Error; err != nil {
		t.Fatalf("create admin: %v", err)
	}
	var svc ResellerService
	user, err := svc.AddReseller(admin, ResellerSpec{
		Username: "money-reseller", Password: "secret", Enable: true, AllowanceGB: 10,
		PricingEnabled: true, PricePerGB: 5,
	})
	if err != nil {
		t.Fatalf("AddReseller: %v", err)
	}
	if err := svc.Recharge(admin, user.Id, 50*oneGB); err != nil {
		t.Fatalf("Recharge: %v", err)
	}
	if got := saleRows(t, user.Id); len(got) != 0 {
		t.Fatalf("sale rows after recharge = %d; want 0", len(got))
	}
	for _, r := range historyRows(t, user.Id) {
		if r.MoneyAmount != 0 {
			t.Errorf("history row %s carries MoneyAmount %v; want 0", r.Type, r.MoneyAmount)
		}
	}
	report, err := svc.SalesReportFor(admin, user.Id, 0, 0)
	if err != nil {
		t.Fatalf("SalesReportFor: %v", err)
	}
	if report.AccountsCreated != 0 || report.ChargedBytes != 0 || report.MoneyTotal != 0 {
		t.Errorf("report = %+v; want all zero after a recharge", report)
	}
}

// Period bounds are inclusive on both ends: rows exactly at from and at to
// count, rows a second outside either end do not.
func TestSalesReportPeriodBoundaries(t *testing.T) {
	newInboundDB(t)
	db := database.GetDB()
	reseller := &model.User{Username: "period-reseller", Password: "x", Enable: true, IsReseller: true}
	if err := db.Create(reseller).Error; err != nil {
		t.Fatalf("create reseller: %v", err)
	}
	if err := db.Create(&model.ResellerProfile{
		UserId: reseller.Id, PricingEnabled: true, PricePerGB: 1,
	}).Error; err != nil {
		t.Fatalf("create profile: %v", err)
	}
	from := time.Now().Add(-24 * time.Hour).Unix()
	to := time.Now().Unix()
	seed := func(at int64, bytes int64, money float64, kind string) {
		t.Helper()
		row := &model.ResellerTransaction{
			ResellerUserId: reseller.Id, Type: ResellerTxSale,
			DeltaBytes: bytes, MoneyAmount: money,
			Detail:    detailJSON(map[string]any{"kind": kind, "chargedBytes": bytes}),
			CreatedAt: at,
		}
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seed sale at %d: %v", at, err)
		}
	}
	seed(from-1, 100*gb, 1000, SaleKindCreate) // outside: before
	seed(from, 1*gb, 10, SaleKindCreate)       // boundary: in
	seed((from+to)/2, 2*gb, 20, SaleKindTopup) // middle: in, not a create
	seed(to, 4*gb, 40, SaleKindCreate)         // boundary: in
	seed(to+1, 200*gb, 2000, SaleKindCreate)   // outside: after

	var svc ResellerService
	report, err := svc.SalesReportSelf(reseller, from, to)
	if err != nil {
		t.Fatalf("SalesReportSelf: %v", err)
	}
	if report.ChargedBytes != 7*gb {
		t.Errorf("ChargedBytes = %d; want %d (boundaries in, neighbours out)", report.ChargedBytes, 7*gb)
	}
	approxMoney(t, report.MoneyTotal, 70, "period MoneyTotal")
	if report.AccountsCreated != 2 {
		t.Errorf("AccountsCreated = %d; want 2 (the top-up is not a create)", report.AccountsCreated)
	}
	// Open bounds include everything.
	all, err := svc.SalesReportSelf(reseller, 0, 0)
	if err != nil {
		t.Fatalf("SalesReportSelf open: %v", err)
	}
	if all.ChargedBytes != 307*gb || all.AccountsCreated != 4 {
		t.Errorf("open report = %+v; want every seeded sale", all)
	}
}

// Scoping: a non-creator admin reads not-found for another admin's reseller,
// a reseller's self report is only his own, and the summary shows a
// non-super admin only the resellers he created while a super admin sees all.
func TestSalesReportScoping(t *testing.T) {
	newInboundDB(t)
	db := database.GetDB()
	creator := &model.User{Username: "sales-creator", Password: "x", Enable: true, Permissions: model.PermManageResellers}
	other := &model.User{Username: "sales-other", Password: "x", Enable: true, Permissions: model.PermManageResellers}
	for _, u := range []*model.User{creator, other} {
		if err := db.Create(u).Error; err != nil {
			t.Fatalf("create admin: %v", err)
		}
	}
	var svc ResellerService
	mine, err := svc.AddReseller(creator, ResellerSpec{
		Username: "sales-mine", Password: "secret", Enable: true, PricingEnabled: true, PricePerGB: 1,
	})
	if err != nil {
		t.Fatalf("AddReseller mine: %v", err)
	}
	theirs, err := svc.AddReseller(other, ResellerSpec{
		Username: "sales-theirs", Password: "secret", Enable: true, PricingEnabled: true, PricePerGB: 1,
	})
	if err != nil {
		t.Fatalf("AddReseller theirs: %v", err)
	}
	now := time.Now().Unix()
	for id, money := range map[int]float64{mine.Id: 11, theirs.Id: 22} {
		row := &model.ResellerTransaction{
			ResellerUserId: id, Type: ResellerTxSale, DeltaBytes: oneGB,
			MoneyAmount: money, Detail: detailJSON(map[string]any{"kind": SaleKindCreate}),
			CreatedAt: now,
		}
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seed sale: %v", err)
		}
	}

	if _, err := svc.SalesReportFor(other, mine.Id, 0, 0); !errors.Is(err, ErrResellerNotFound) {
		t.Errorf("non-creator SalesReportFor err = %v; want ErrResellerNotFound", err)
	}
	self, err := svc.SalesReportSelf(mine, 0, 0)
	if err != nil {
		t.Fatalf("SalesReportSelf: %v", err)
	}
	approxMoney(t, self.MoneyTotal, 11, "self MoneyTotal")
	if _, err := svc.SalesReportSelf(creator, 0, 0); !errors.Is(err, ErrNotAReseller) {
		t.Errorf("admin SalesReportSelf err = %v; want ErrNotAReseller", err)
	}

	summary, err := svc.SalesSummaryFor(creator, 0, 0)
	if err != nil {
		t.Fatalf("SalesSummaryFor creator: %v", err)
	}
	if len(summary.Rows) != 1 || summary.Rows[0].ResellerUserId != mine.Id {
		t.Fatalf("creator summary rows = %+v; want only his reseller", summary.Rows)
	}
	approxMoney(t, summary.MoneyTotal, 11, "creator summary MoneyTotal")

	superSummary, err := svc.SalesSummaryFor(&model.User{IsSuperAdmin: true}, 0, 0)
	if err != nil {
		t.Fatalf("SalesSummaryFor super: %v", err)
	}
	if len(superSummary.Rows) != 2 {
		t.Fatalf("super summary rows = %d; want both resellers", len(superSummary.Rows))
	}
	approxMoney(t, superSummary.MoneyTotal, 33, "super summary MoneyTotal")
	if superSummary.AccountsCreated != 2 {
		t.Errorf("super summary AccountsCreated = %d; want 2", superSummary.AccountsCreated)
	}
}

// The currency label is a panel setting: empty by default, and once set it
// rides on balances and sales reports alike.
func TestCurrencyLabelSettingFlowsToMoneyDisplays(t *testing.T) {
	_, reseller, _ := seedTemplateWorld(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, PricingEnabled: true, PricePerGB: 1,
	}, false)
	var ss SettingService
	if got := ss.GetCurrencyLabel(); got != "" {
		t.Fatalf("default currency label = %q; want empty", got)
	}
	if err := ss.setString("currencyLabel", "تومان"); err != nil {
		t.Fatalf("set currencyLabel: %v", err)
	}
	var svc ResellerService
	if bal := svc.BalanceFor(reseller); bal.CurrencyLabel != "تومان" {
		t.Errorf("BalanceFor currency label = %q; want تومان", bal.CurrencyLabel)
	}
	report, err := svc.SalesReportSelf(reseller, 0, 0)
	if err != nil {
		t.Fatalf("SalesReportSelf: %v", err)
	}
	if report.CurrencyLabel != "تومان" || len(report.Rows) != 1 || report.Rows[0].CurrencyLabel != "تومان" {
		t.Errorf("report currency labels = %q / %+v; want تومان throughout", report.CurrencyLabel, report.Rows)
	}
	// And through AllSetting, the shape the settings page binds and saves.
	all, err := ss.GetAllSetting()
	if err != nil {
		t.Fatalf("GetAllSetting: %v", err)
	}
	if all.CurrencyLabel != "تومان" {
		t.Errorf("AllSetting currency label = %q; want تومان", all.CurrencyLabel)
	}
}

// Pricing fields round-trip through Add/UpdateReseller, a negative price is
// clamped to 0, and a price change is a recorded limit change.
func TestResellerPricingRoundTrip(t *testing.T) {
	newInboundDB(t)
	db := database.GetDB()
	admin := &model.User{Username: "pricing-admin", Password: "x", Enable: true, IsSuperAdmin: true}
	if err := db.Create(admin).Error; err != nil {
		t.Fatalf("create admin: %v", err)
	}
	var svc ResellerService
	user, err := svc.AddReseller(admin, ResellerSpec{
		Username: "pricing-reseller", Password: "secret", Enable: true,
		PricingEnabled: true, PricePerGB: 4.5,
	})
	if err != nil {
		t.Fatalf("AddReseller: %v", err)
	}
	p, err := svc.ProfileFor(user.Id)
	if err != nil {
		t.Fatalf("ProfileFor: %v", err)
	}
	if !p.PricingEnabled || p.PricePerGB != 4.5 {
		t.Fatalf("profile pricing = %v/%v; want on at 4.5", p.PricingEnabled, p.PricePerGB)
	}
	if err := svc.UpdateReseller(admin, user.Id, ResellerSpec{
		Username: "pricing-reseller", Enable: true, PricingEnabled: true, PricePerGB: -2,
	}); err != nil {
		t.Fatalf("UpdateReseller: %v", err)
	}
	p, err = svc.ProfileFor(user.Id)
	if err != nil {
		t.Fatalf("ProfileFor 2: %v", err)
	}
	if p.PricePerGB != 0 {
		t.Errorf("PricePerGB after negative update = %v; want clamped 0", p.PricePerGB)
	}
	changes := rowsOfType(historyRows(t, user.Id), ResellerTxLimitChange)
	if len(changes) != 1 {
		t.Errorf("limit_change rows = %d; want 1 for the price change", len(changes))
	}
}

// Composition of 2.2 silos with 2.7 money: a sale out of a coefficient-2
// silo is debited 20 charged units by the bucket, but the customer bought
// 10 raw GB — so the sale row and its money snapshot are for the RAW 10 GB
// (10 × PricePerGB), not double. The sales report must agree.
func TestSaleFromCoefficientSiloSnapshotsRawBytesNotChargedUnits(t *testing.T) {
	reseller := seedCapsReseller(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, PricingEnabled: true, PricePerGB: 3,
	})
	inbound := seedCapsInbound(t, 42201)
	silo := seedSilo(t, reseller.Id, inbound.Id, 100*gb, 2)

	rs := &ResellerService{}
	ticket, err := rs.PrepareClientCreate(reseller, siloCreateBody("silo-priced", inbound.Id, 10*gb))
	if err != nil {
		t.Fatalf("PrepareClientCreate on silo inbound: %v", err)
	}
	if ticket.Quote.DeltaSpent != 20*gb {
		t.Fatalf("Quote DeltaSpent = %d; want %d charged units (10 raw GB at coeff 2)", ticket.Quote.DeltaSpent, 20*gb)
	}
	if ticket.Quote.RawDeltaSpent != 10*gb {
		t.Fatalf("Quote RawDeltaSpent = %d; want the raw %d", ticket.Quote.RawDeltaSpent, 10*gb)
	}
	if got := siloSpent(t, silo.Id); got != 20*gb {
		t.Errorf("silo SpentBytes = %d; want %d charged units", got, 20*gb)
	}
	sales := saleRows(t, reseller.Id)
	if len(sales) != 1 {
		t.Fatalf("sale rows = %d; want 1", len(sales))
	}
	if sales[0].DeltaBytes != 10*gb {
		t.Errorf("sale DeltaBytes = %d; want the raw %d, not charged units", sales[0].DeltaBytes, 10*gb)
	}
	approxMoney(t, sales[0].MoneyAmount, 30, "silo sale MoneyAmount (10 raw GB at 3/GB, not 20 units)")

	report, err := rs.SalesReportSelf(reseller, 0, 0)
	if err != nil {
		t.Fatalf("SalesReportSelf: %v", err)
	}
	if report.ChargedBytes != 10*gb {
		t.Errorf("report ChargedBytes = %d; want the raw %d", report.ChargedBytes, 10*gb)
	}
	approxMoney(t, report.GBSold, 10, "report GBSold")
	approxMoney(t, report.MoneyTotal, 30, "report MoneyTotal")
}
