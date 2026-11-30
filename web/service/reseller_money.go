package service

import (
	"encoding/json"
	"errors"
	"sort"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
)

// --- money / pricing layer (phase 2.7) ----------------------------------------
//
// A REPORTING VENEER over the byte ledger, and nothing more. The hard rule of
// this file: bytes remain the only ledger. Money never gates, blocks or
// alters a charge — Quote, reserve and the balance checks neither read nor
// know about anything here. Pricing only observes a charge that has already
// been decided in bytes and snapshots what it was worth, so the sales report
// can speak in currency without the currency ever being able to stop a sale.
//
// The snapshot is taken AT CHARGE TIME and stored on the charge's history row
// (ResellerTransaction.MoneyAmount, Type "sale"): the price in force when the
// bytes moved, frozen. Recomputing at report time would let a later price
// edit rewrite past sales, which is exactly the history-rewriting the byte
// ledger's design refuses everywhere else.
//
// What counts as a sale: a charge event carrying a POSITIVE charged-bytes
// delta — a client create, a top-up (single or bulk), a paid traffic reset.
// What does NOT:
//   - a wallet RECHARGE: topping up the reseller's allowance is the admin
//     stocking the shelf, not a sale off it, so recharge rows keep
//     MoneyAmount 0 and never appear in the sales report;
//   - deletes, deducts and refunds: they write no sale row and no negative
//     money. The sales report counts GROSS sales — what was sold, not what
//     survived — the same way SpentBytes' history is not unwound by a delete.
//
// "GB" here is the panel's GB everywhere else: oneGB = 1024*1024*1024 bytes,
// the unit gbToBytes converts operator GB in and SizeFormatter.ONE_GB /
// common.FormatTraffic divide by. (The phase-2.7 brief wrote the formula as
// chargedBytes/1e9; that decimal GB appears nowhere in this panel, and using
// it would make a "10 GB" account — 10*oneGB bytes by every other rule —
// snapshot as 10.74 GB of sales. The panel's own definition wins.)

// moneyForCharge prices one positive charge in major currency units.
// templatePrice > 0 (a create from a priced template) wins outright: a flat
// price is a price for the ACCOUNT, not for its volume. Otherwise the charge
// is GB sold × the reseller's PricePerGB. Pricing off, or no per-GB price and
// no template price, snapshots 0 — the sale still happened in bytes, it just
// has no money figure attached.
//
// rawBytes is the RAW traffic sold, never silo charged units: callers pass
// Quote.RawDeltaSpent (see recordTicketSale), so a coefficient-2 silo sale
// of 10 GB prices 10 GB, not the 20 units the bucket was debited.
func moneyForCharge(p model.ResellerProfile, rawBytes int64, templatePrice float64) float64 {
	if !p.PricingEnabled || rawBytes <= 0 {
		return 0
	}
	if templatePrice > 0 {
		return templatePrice
	}
	if p.PricePerGB <= 0 {
		return 0
	}
	return float64(rawBytes) / float64(oneGB) * p.PricePerGB
}

// moneyEquivalent renders a byte figure in money at a profile's per-GB
// price, for balance displays. 0 whenever pricing is off or unpriced: the
// fields are additive and a caller can tell "no pricing" from PricingEnabled
// itself rather than from a zero that might be a real zero.
func moneyEquivalent(p model.ResellerProfile, bytes int64) float64 {
	if !p.PricingEnabled || p.PricePerGB <= 0 || bytes <= 0 {
		return 0
	}
	return float64(bytes) / float64(oneGB) * p.PricePerGB
}

// currencyLabel is the panel's money label (SettingService's currencyLabel
// setting), read fresh so a settings save shows up without a restart.
func currencyLabel() string {
	var ss SettingService
	return ss.GetCurrencyLabel()
}

// logSale appends one sale history row for a committed positive charge and
// returns its id (0 when the write failed). Like every history write it is
// best-effort: a failed snapshot loses a report line, never the charge, so
// the error is logged and swallowed. The id lets Rollback remove the row
// again when the client write the charge paid for fails and the reservation
// is unwound — a sale that never landed is not a sale.
//
// DeltaBytes carries the RAW bytes sold (see model.ResellerTransaction) —
// the traffic the customer received, NOT silo charged units: when a sale is
// charged out of a coefficient silo (phase 2.2), the bucket is debited
// ceil(raw × coefficient) units, but the customer still only bought the raw
// bytes, so the sale row and its money snapshot are stated in raw bytes.
// For the global wallet raw == charged and the two readings coincide. The
// Detail names the kind, so the report can tell a create (an account
// sold) from a top-up or reset (traffic sold onto an existing account).
func (s *ResellerService) logSale(resellerUserId, actorUserId int, kind string, rawBytes int64, money float64, email string, templateId int) int {
	row := &model.ResellerTransaction{
		ResellerUserId: resellerUserId,
		ActorUserId:    actorUserId,
		Type:           ResellerTxSale,
		DeltaBytes:     rawBytes,
		MoneyAmount:    money,
		Detail: detailJSON(map[string]any{
			"kind":         kind,
			"chargedBytes": rawBytes,
			"email":        email,
			"templateId":   templateId,
		}),
		CreatedAt: time.Now().Unix(),
	}
	if err := database.GetDB().Create(row).Error; err != nil {
		logger.Warning("reseller money: cannot record sale for reseller ", resellerUserId, ": ", err)
		return 0
	}
	return row.Id
}

// dropSaleRows removes sale rows a rollback made untrue. Best-effort like
// the write: a row that survives is a report line an admin can see and
// discount, never a balance error.
func dropSaleRows(ids []int) {
	if len(ids) == 0 {
		return
	}
	if err := database.GetDB().Where("id IN (?) AND type = ?", ids, ResellerTxSale).
		Delete(&model.ResellerTransaction{}).Error; err != nil {
		logger.Warning("reseller money: cannot drop rolled-back sale rows: ", err)
	}
}

// recordTicketSale snapshots the money for a single-account charge (create,
// update, reset) whose reservation has committed. Called by the Prepare*
// paths after reserve, never by reserve itself: the ticket is what knows
// whether this was a create (and from which template), and keeping the sale
// write beside the low-balance check keeps every post-charge record in the
// same place. A non-positive delta sold nothing and records nothing.
func (s *ResellerService) recordTicketSale(t *ChargeTicket, profile *model.ResellerProfile, kind string, templateId int, templatePrice float64) {
	if t == nil || !t.Active || profile == nil || t.Quote.DeltaSpent <= 0 {
		return
	}
	// RAW bytes sold, not charged units (phase 2.2 × 2.7): Quote.DeltaSpent
	// is in the bucket's charged units — ceil(raw × coefficient) for a silo
	// — while the customer received only the raw quota delta, and the sale
	// (its GB and its money) is about what the customer bought. Quote
	// carries that figure as RawDeltaSpent; in the global wallet it equals
	// DeltaSpent. The fallback covers hand-built tickets on the global
	// wallet (SiloId 0), where raw == charged by definition.
	raw := t.Quote.RawDeltaSpent
	if raw <= 0 && t.SiloId == 0 {
		raw = t.Quote.DeltaSpent
	}
	if raw <= 0 {
		return
	}
	money := moneyForCharge(*profile, raw, templatePrice)
	t.SaleTxId = s.logSale(t.UserId, t.UserId, kind, raw, money, t.Email, templateId)
}

// --- sales report ---------------------------------------------------------------

// Sale kinds recorded in a sale row's Detail. Only SaleKindCreate counts as
// an account created in the report; the others sold traffic, not accounts.
const (
	SaleKindCreate    = "create"
	SaleKindTopup     = "topup"
	SaleKindReset     = "reset"
	SaleKindBulkTopup = "bulk_topup"
)

// ResellerSales is one reseller's sales over a period: accounts created, GB
// sold and the money those sales snapshotted, all GROSS (deletes and refunds
// never subtract; see the file comment).
type ResellerSales struct {
	ResellerUserId  int     `json:"resellerUserId"`
	Username        string  `json:"username"`
	AccountsCreated int64   `json:"accountsCreated"`
	ChargedBytes    int64   `json:"chargedBytes"`
	GBSold          float64 `json:"gbSold"`
	MoneyTotal      float64 `json:"moneyTotal"`
	PricingEnabled  bool    `json:"pricingEnabled"`
	PricePerGB      float64 `json:"pricePerGb"`
	CurrencyLabel   string  `json:"currencyLabel"`
}

// SalesReport is a period's sales: one row per reseller in scope (zero rows
// included, so the summary can show who sold nothing) plus the totals.
// From/To are unix SECONDS and both bounds are INCLUSIVE; 0 leaves that end
// open.
type SalesReport struct {
	From            int64           `json:"from"`
	To              int64           `json:"to"`
	CurrencyLabel   string          `json:"currencyLabel"`
	Rows            []ResellerSales `json:"rows"`
	AccountsCreated int64           `json:"accountsCreated"`
	ChargedBytes    int64           `json:"chargedBytes"`
	GBSold          float64         `json:"gbSold"`
	MoneyTotal      float64         `json:"moneyTotal"`
}

// saleDetail is the part of a sale row's Detail the report reads.
type saleDetail struct {
	Kind string `json:"kind"`
}

// aggregateSales folds sale rows into per-reseller figures. Rows are read
// whole and folded in Go because "accounts created" lives in the Detail
// JSON, which the store cannot group by portably; sale volume per reseller
// is report-scale, not ledger-scale.
func aggregateSales(rows []model.ResellerTransaction) map[int]*ResellerSales {
	byUser := map[int]*ResellerSales{}
	for _, r := range rows {
		agg := byUser[r.ResellerUserId]
		if agg == nil {
			agg = &ResellerSales{ResellerUserId: r.ResellerUserId}
			byUser[r.ResellerUserId] = agg
		}
		if r.DeltaBytes > 0 {
			agg.ChargedBytes += r.DeltaBytes
		}
		agg.MoneyTotal += r.MoneyAmount
		var d saleDetail
		if err := json.Unmarshal([]byte(r.Detail), &d); err == nil && d.Kind == SaleKindCreate {
			agg.AccountsCreated++
		}
	}
	for _, agg := range byUser {
		agg.GBSold = float64(agg.ChargedBytes) / float64(oneGB)
	}
	return byUser
}

// salesInPeriod loads the sale rows for the given resellers inside the
// inclusive [from, to] window (a 0 bound is open on that side).
func salesInPeriod(resellerIds []int, from, to int64) (map[int]*ResellerSales, error) {
	if len(resellerIds) == 0 {
		return map[int]*ResellerSales{}, nil
	}
	q := database.GetDB().Model(&model.ResellerTransaction{}).
		Where("type = ? AND reseller_user_id IN (?)", ResellerTxSale, resellerIds)
	if from > 0 {
		q = q.Where("created_at >= ?", from)
	}
	if to > 0 {
		q = q.Where("created_at <= ?", to)
	}
	var rows []model.ResellerTransaction
	if err := q.Find(&rows).Error; err != nil {
		return nil, err
	}
	return aggregateSales(rows), nil
}

// buildSalesReport assembles a report over an explicit reseller set: every
// member gets a row (zero-filled when they sold nothing in the period), and
// the totals are the rows' sums.
func (s *ResellerService) buildSalesReport(members []ResellerSales, from, to int64) (*SalesReport, error) {
	ids := make([]int, 0, len(members))
	for _, m := range members {
		ids = append(ids, m.ResellerUserId)
	}
	aggs, err := salesInPeriod(ids, from, to)
	if err != nil {
		return nil, err
	}
	label := currencyLabel()
	report := &SalesReport{From: from, To: to, CurrencyLabel: label, Rows: []ResellerSales{}}
	for _, m := range members {
		row := m
		row.CurrencyLabel = label
		if agg := aggs[m.ResellerUserId]; agg != nil {
			row.AccountsCreated = agg.AccountsCreated
			row.ChargedBytes = agg.ChargedBytes
			row.GBSold = agg.GBSold
			row.MoneyTotal = agg.MoneyTotal
		}
		report.Rows = append(report.Rows, row)
		report.AccountsCreated += row.AccountsCreated
		report.ChargedBytes += row.ChargedBytes
		report.MoneyTotal += row.MoneyTotal
	}
	report.GBSold = float64(report.ChargedBytes) / float64(oneGB)
	sort.Slice(report.Rows, func(i, j int) bool {
		return report.Rows[i].ResellerUserId < report.Rows[j].ResellerUserId
	})
	return report, nil
}

// SalesReportFor is the managing admin's sales report for ONE reseller,
// scoped by manageable() like every other reseller endpoint: a non-creator
// admin gets ErrResellerNotFound, not a forbidden.
func (s *ResellerService) SalesReportFor(caller *model.User, id int, from, to int64) (*SalesReport, error) {
	user, profile, err := s.manageable(caller, id)
	if err != nil {
		return nil, err
	}
	return s.buildSalesReport([]ResellerSales{{
		ResellerUserId: user.Id, Username: user.Username,
		PricingEnabled: profile.PricingEnabled, PricePerGB: profile.PricePerGB,
	}}, from, to)
}

// SalesReportSelf is the reseller's own sales report. It resolves the caller
// as the reseller, so there is no id to aim at anyone else with: a
// non-reseller is refused outright, exactly like UsageReportSelf.
func (s *ResellerService) SalesReportSelf(user *model.User, from, to int64) (*SalesReport, error) {
	if user == nil || !user.IsReseller {
		return nil, ErrNotAReseller
	}
	profile, err := s.ProfileFor(user.Id)
	if err != nil {
		return nil, err
	}
	return s.buildSalesReport([]ResellerSales{{
		ResellerUserId: user.Id, Username: user.Username,
		PricingEnabled: profile.PricingEnabled, PricePerGB: profile.PricePerGB,
	}}, from, to)
}

// SalesSummaryFor is the all-resellers sales summary for an admin holding
// PermManageResellers: a super admin sees every reseller, anyone else only
// the resellers they created — the same CreatedBy scoping as GetResellers,
// enforced here in the service rather than by the route, which only proves
// the permission bit.
func (s *ResellerService) SalesSummaryFor(caller *model.User, from, to int64) (*SalesReport, error) {
	if caller == nil {
		return nil, errors.New("not logged in")
	}
	db := database.GetDB()
	q := db.Model(&model.ResellerProfile{})
	if !caller.IsSuperAdmin {
		q = q.Where("created_by = ?", caller.Id)
	}
	var profiles []model.ResellerProfile
	if err := q.Find(&profiles).Error; err != nil {
		return nil, err
	}
	if len(profiles) == 0 {
		return s.buildSalesReport(nil, from, to)
	}
	ids := make([]int, 0, len(profiles))
	byUser := make(map[int]model.ResellerProfile, len(profiles))
	for _, p := range profiles {
		ids = append(ids, p.UserId)
		byUser[p.UserId] = p
	}
	var users []*model.User
	if err := db.Model(model.User{}).Select("id", "username").
		Where("id IN (?) AND is_reseller = ?", ids, true).Find(&users).Error; err != nil {
		return nil, err
	}
	members := make([]ResellerSales, 0, len(users))
	for _, u := range users {
		p := byUser[u.Id]
		members = append(members, ResellerSales{
			ResellerUserId: u.Id, Username: u.Username,
			PricingEnabled: p.PricingEnabled, PricePerGB: p.PricePerGB,
		})
	}
	return s.buildSalesReport(members, from, to)
}
