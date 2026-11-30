package service

import (
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// --- sales dashboard (phase 2.9) ------------------------------------------------
//
// One read-only aggregate behind the Sales Dashboard page: what a reseller
// sold today and this month, how many of their customers are actually live,
// where their wallet stands, and the last few things that happened to it.
// Every figure is borrowed from an existing source rather than recomputed in
// a new dialect — sales come from the phase 2.7 sale-row aggregation over
// the history ledger, the wallet IS BalanceFor, the recent rows ARE the
// phase 1.5 history query, and the subtree block reuses phase 2.5's
// SubtreeFor — so the dashboard cannot disagree with the pages those
// surfaces already render.
//
// The sales windows are SERVER-LOCAL, like the daily-usage snapshots
// (startOfDay documents why): "today" is since local midnight, "this month"
// since local midnight on the 1st. The panel and its operator share a server
// clock, so local is the operator's day.

// ResellerSalesWindow is one period's sales for a set of resellers: accounts
// created, raw GB sold and the money those sales snapshotted. Money is 0
// when pricing is off — the sale still happened in bytes (see
// reseller_money.go), so GB is always meaningful and money only when priced.
type ResellerSalesWindow struct {
	AccountsCreated int64   `json:"accountsCreated"`
	ChargedBytes    int64   `json:"chargedBytes"`
	GBSold          float64 `json:"gbSold"`
	MoneyTotal      float64 `json:"moneyTotal"`
}

// ResellerSubtreeDashboard is the subtree block, present only when the
// reseller HAS direct subs (phase 2.5): the wallet/client aggregate over
// self + subs (SubtreeTotals) plus the same sales windows computed over the
// whole subtree, so a parent can see what the family sold, not only what
// they sold personally.
type ResellerSubtreeDashboard struct {
	Totals     SubtreeTotals       `json:"totals"`
	SalesToday ResellerSalesWindow `json:"salesToday"`
	SalesMonth ResellerSalesWindow `json:"salesMonth"`
}

// ResellerDashboard is the whole page payload for one reseller.
type ResellerDashboard struct {
	ResellerUserId int                 `json:"resellerUserId"`
	Username       string              `json:"username"`
	SalesToday     ResellerSalesWindow `json:"salesToday"`
	SalesMonth     ResellerSalesWindow `json:"salesMonth"`
	// ActiveCustomers counts the reseller's clients that are live right now
	// (see customerCounts for the exact definition); TotalCustomers is every
	// client on their ledger, live or not.
	ActiveCustomers    int64                     `json:"activeCustomers"`
	TotalCustomers     int64                     `json:"totalCustomers"`
	Wallet             Balance                   `json:"wallet"`
	RecentTransactions []ResellerTransactionView `json:"recentTransactions"`
	Subtree            *ResellerSubtreeDashboard `json:"subtree,omitempty"`
}

// ResellerDashboardFor assembles the dashboard for one reseller.
//
// Scoping follows the panel's IDOR conventions, with the one twist the page
// needs: a RESELLER caller always gets their OWN dashboard — resellerId is
// ignored, never honoured — so there is no id a reseller can aim at another
// reseller's figures. An ADMIN caller must hold PermManageResellers AND
// manage this reseller (manageable, the phase 2.5 generalized chain: creator,
// or the creator of its parent); anything else is ErrResellerNotFound, not a
// forbidden, exactly like every other reseller endpoint. A super admin
// manages any reseller (manageable's own rule).
func (s *ResellerService) ResellerDashboardFor(caller *model.User, resellerId int) (*ResellerDashboard, error) {
	if caller == nil {
		return nil, ErrResellerNotFound
	}
	var user *model.User
	if caller.IsReseller {
		if _, err := s.ProfileFor(caller.Id); err != nil {
			return nil, err
		}
		user = caller
	} else {
		if !caller.Can(model.PermManageResellers) {
			return nil, ErrResellerNotFound
		}
		u, _, err := s.manageable(caller, resellerId)
		if err != nil {
			return nil, err
		}
		user = u
	}

	now := time.Now()
	todayFrom := startOfDay(now).Unix()
	monthFrom := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location()).Unix()

	dash := &ResellerDashboard{
		ResellerUserId:     user.Id,
		Username:           user.Username,
		Wallet:             s.BalanceFor(user),
		RecentTransactions: []ResellerTransactionView{},
	}
	var err error
	if dash.SalesToday, err = s.salesWindow([]int{user.Id}, todayFrom); err != nil {
		return nil, err
	}
	if dash.SalesMonth, err = s.salesWindow([]int{user.Id}, monthFrom); err != nil {
		return nil, err
	}
	if dash.ActiveCustomers, dash.TotalCustomers, err = s.customerCounts(user.Id); err != nil {
		return nil, err
	}
	if dash.RecentTransactions, err = s.historyViews(user.Id, 10); err != nil {
		return nil, err
	}

	// The subtree block exists only when there ARE subs to aggregate: a
	// reseller without subs gets no block at all, not a copy of their own
	// figures wearing a second hat.
	subtree, err := s.SubtreeFor(user.Id)
	if err != nil {
		return nil, err
	}
	if subtree.SubCount > 0 {
		subIds, err := s.directSubIds(user.Id)
		if err != nil {
			return nil, err
		}
		family := append([]int{user.Id}, subIds...)
		block := &ResellerSubtreeDashboard{Totals: subtree}
		if block.SalesToday, err = s.salesWindow(family, todayFrom); err != nil {
			return nil, err
		}
		if block.SalesMonth, err = s.salesWindow(family, monthFrom); err != nil {
			return nil, err
		}
		dash.Subtree = block
	}
	return dash, nil
}

// salesWindow folds the sale rows of the given resellers since `from` (unix
// seconds, inclusive; the window is open on the right — a dashboard window
// always ends "now") into one set of figures, reusing the phase 2.7
// aggregation so the dashboard and the sales report count a sale the same
// way.
func (s *ResellerService) salesWindow(resellerIds []int, from int64) (ResellerSalesWindow, error) {
	aggs, err := salesInPeriod(resellerIds, from, 0)
	if err != nil {
		return ResellerSalesWindow{}, err
	}
	var w ResellerSalesWindow
	for _, agg := range aggs {
		w.AccountsCreated += agg.AccountsCreated
		w.ChargedBytes += agg.ChargedBytes
		w.MoneyTotal += agg.MoneyTotal
	}
	w.GBSold = float64(w.ChargedBytes) / float64(oneGB)
	return w, nil
}

// directSubIds lists a reseller's direct sub-resellers' user ids (phase 2.5:
// profiles whose ParentId names this reseller; nesting is one level, so
// direct is the whole subtree below the root).
func (s *ResellerService) directSubIds(userId int) ([]int, error) {
	var ids []int
	err := database.GetDB().Model(&model.ResellerProfile{}).
		Where("parent_id = ?", userId).Order("user_id asc").Pluck("user_id", &ids).Error
	return ids, err
}

// customerCounts counts a reseller's customers, total and active.
//
// ACTIVE is the panel's own three-part test, each leg read from the field
// the panel itself enforces by:
//   - ENABLED: the account's settings entry reads enable=true on at least
//     one inbound serving it (liveOwnedEmails — the AND of the account flag
//     and the per-inbound membership switch; ClientTraffic.Enable is one
//     panel-wide flag the membership switch deliberately does not write, so
//     it cannot answer this, exactly as ActiveClientCount documents);
//   - NOT EXPIRED: the account's ClientTraffic.ExpiryTime (millis) is 0
//     (never expires) or still in the future — the depletion sweep's own
//     test in InboundService;
//   - NOT TRAFFIC-EXHAUSTED: the account has not used up its quota —
//     depletedAfter, the enforcement job's own Up+Down >= Total test, with
//     Total 0 (unlimited) never exhausted.
//
// An account with NO ClientTraffic row cannot be proven expired or
// exhausted, so an enabled one counts as active: the row is written when the
// account is created, and its absence is a data gap, not a state the panel
// anywhere else treats as "dead".
func (s *ResellerService) customerCounts(userId int) (active int64, total int64, err error) {
	emails, err := s.ownedEmailList(userId)
	if err != nil {
		return 0, 0, err
	}
	seen := map[string]bool{}
	owned := make([]string, 0, len(emails))
	for _, e := range emails {
		key := emailKey(e)
		if seen[key] {
			continue
		}
		seen[key] = true
		owned = append(owned, e)
	}
	total = int64(len(owned))
	if total == 0 {
		return 0, 0, nil
	}

	live, err := s.liveOwnedEmails(userId)
	if err != nil {
		return 0, 0, err
	}
	liveSet := make(map[string]bool, len(live))
	for _, e := range live {
		liveSet[emailKey(e)] = true
	}

	keys := make([]string, 0, len(owned))
	for _, e := range owned {
		keys = append(keys, emailKey(e))
	}
	var traffics []xray.ClientTraffic
	if err := database.GetDB().Model(&xray.ClientTraffic{}).
		Where("LOWER(TRIM(email)) IN (?)", keys).Find(&traffics).Error; err != nil {
		return 0, 0, err
	}
	byKey := make(map[string]*xray.ClientTraffic, len(traffics))
	for i := range traffics {
		byKey[emailKey(traffics[i].Email)] = &traffics[i]
	}

	nowMillis := time.Now().UnixMilli()
	for _, e := range owned {
		key := emailKey(e)
		if !liveSet[key] {
			continue
		}
		if ct := byKey[key]; ct != nil {
			if ct.ExpiryTime > 0 && ct.ExpiryTime <= nowMillis {
				continue // expired
			}
			if depletedAfter(ct, ct.Total) {
				continue // traffic-exhausted
			}
		}
		active++
	}
	return active, total, nil
}
