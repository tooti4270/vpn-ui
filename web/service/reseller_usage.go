package service

import (
	"sort"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"gorm.io/gorm/clause"
)

// --- usage report ---------------------------------------------------------------

// ResellerInboundUsage is one inbound's slice of a reseller's usage report:
// the owned accounts it serves and what they moved through it.
type ResellerInboundUsage struct {
	InboundId int            `json:"inboundId"`
	Remark    string         `json:"remark"`
	Protocol  model.Protocol `json:"protocol"`
	Port      int            `json:"port"`
	Clients   int            `json:"clients"`
	Up        int64          `json:"up"`
	Down      int64          `json:"down"`
	AllTime   int64          `json:"allTime"`
	// Shared marks a figure that includes the account pool Xray could not
	// attribute to one inbound (see attachClientStats): it is shown on every
	// Xray-native inbound serving the reseller's accounts, and is the SAME
	// bytes on each, never a per-inbound split of them.
	Shared bool `json:"shared"`
}

// ResellerDailyPoint is one day of a reseller's usage series.
type ResellerDailyPoint struct {
	Day          int64 `json:"day"` // unix seconds of the day's start (local)
	AllTimeBytes int64 `json:"allTimeBytes"`
	// UsedBytes is the day's usage: this day's cumulative minus the previous
	// snapshot's. -1 on the first day ever recorded, where there is no
	// previous figure to diff against and any number would be invented.
	UsedBytes int64 `json:"usedBytes"`
}

// ResellerUsageReport is a reseller's usage, per inbound and per day.
type ResellerUsageReport struct {
	ResellerUserId int                    `json:"resellerUserId"`
	Username       string                 `json:"username"`
	TotalUp        int64                  `json:"totalUp"`
	TotalDown      int64                  `json:"totalDown"`
	TotalAllTime   int64                  `json:"totalAllTime"`
	ClientCount    int                    `json:"clientCount"`
	PerInbound     []ResellerInboundUsage `json:"perInbound"`
	Daily          []ResellerDailyPoint   `json:"daily"`
	// HasDaily is false until the traffic job has written at least one
	// snapshot for this reseller, so the UI can say the series starts today
	// instead of rendering an empty table that reads as "no usage".
	HasDaily bool `json:"hasDaily"`
}

// UsageReportFor is the managing admin's view of a reseller's usage, scoped
// by manageable() like the rest of the reseller endpoints.
func (s *ResellerService) UsageReportFor(caller *model.User, id int) (*ResellerUsageReport, error) {
	user, _, err := s.manageable(caller, id)
	if err != nil {
		return nil, err
	}
	return s.usageReport(user)
}

// UsageReportSelf is the reseller's own report. It resolves the caller as the
// reseller, so there is no id to aim at anyone else with: a non-reseller is
// refused outright.
func (s *ResellerService) UsageReportSelf(user *model.User) (*ResellerUsageReport, error) {
	if user == nil || !user.IsReseller {
		return nil, ErrNotAReseller
	}
	return s.usageReport(user)
}

// usageReport aggregates one reseller's usage from the two sources that
// exist: client_traffics (the authoritative per-account totals) divided by
// the account_inbounds breakdown, and the daily snapshots.
//
// The per-inbound split deliberately mirrors attachClientStats' rendering
// rules, so this report cannot disagree with the inbounds page about the
// same bytes: a membership's own share where the panel could attribute one,
// plus the unattributed Xray pool shown (flagged Shared) on every
// Xray-native inbound serving the account.
func (s *ResellerService) usageReport(user *model.User) (*ResellerUsageReport, error) {
	db := database.GetDB()
	report := &ResellerUsageReport{
		ResellerUserId: user.Id,
		Username:       user.Username,
		PerInbound:     []ResellerInboundUsage{},
		Daily:          []ResellerDailyPoint{},
	}

	emails, err := s.ownedEmailList(user.Id)
	if err != nil {
		return nil, err
	}
	report.ClientCount = len(emails)
	if len(emails) == 0 {
		return report, nil
	}
	keys := make([]string, 0, len(emails))
	for _, e := range emails {
		keys = append(keys, emailKey(e))
	}

	// The accounts' authoritative totals, and the pooled remainder left after
	// every attributable share is taken out of them.
	var traffics []xray.ClientTraffic
	if err := db.Model(&xray.ClientTraffic{}).
		Where("LOWER(TRIM(email)) IN (?)", keys).Find(&traffics).Error; err != nil {
		return nil, err
	}
	totalByKey := make(map[string]*xray.ClientTraffic, len(traffics))
	for i := range traffics {
		totalByKey[emailKey(traffics[i].Email)] = &traffics[i]
		report.TotalUp += traffics[i].Up
		report.TotalDown += traffics[i].Down
		report.TotalAllTime += traffics[i].AllTime
	}

	// Membership shares for exactly this reseller's accounts.
	type shareRow struct {
		InboundId int
		Email     string
		Protocol  model.Protocol
		Up        int64
		Down      int64
		AllTime   int64
	}
	var shares []shareRow
	if err := db.Table("account_inbounds").
		Select("account_inbounds.inbound_id AS inbound_id, accounts.email AS email, "+
			"inbounds.protocol AS protocol, "+
			"COALESCE(account_inbounds.up, 0) AS up, COALESCE(account_inbounds.down, 0) AS down, "+
			"COALESCE(account_inbounds.all_time, 0) AS all_time").
		Joins("JOIN accounts ON accounts.id = account_inbounds.account_id").
		Joins("JOIN inbounds ON inbounds.id = account_inbounds.inbound_id").
		Where("LOWER(TRIM(accounts.email)) IN (?)", keys).
		Scan(&shares).Error; err != nil {
		return nil, err
	}

	byInbound := map[int]*ResellerInboundUsage{}
	clientsOn := map[int]map[string]bool{}
	servedKeys := map[int]map[string]bool{} // inbound -> owned accounts it serves
	var pooledUp, pooledDown, pooledAll int64
	attributed := map[string]bool{}
	for _, sh := range shares {
		key := emailKey(sh.Email)
		attributed[key] = true
		row := byInbound[sh.InboundId]
		if row == nil {
			row = &ResellerInboundUsage{InboundId: sh.InboundId, Protocol: sh.Protocol}
			byInbound[sh.InboundId] = row
			clientsOn[sh.InboundId] = map[string]bool{}
			servedKeys[sh.InboundId] = map[string]bool{}
		}
		row.Up += sh.Up
		row.Down += sh.Down
		row.AllTime += sh.AllTime
		if !clientsOn[sh.InboundId][key] {
			clientsOn[sh.InboundId][key] = true
			row.Clients++
		}
		servedKeys[sh.InboundId][key] = true
	}
	// The pooled remainder is per ACCOUNT (total minus its shares), summed.
	shareByKey := map[string][3]int64{}
	for _, sh := range shares {
		k := emailKey(sh.Email)
		v := shareByKey[k]
		v[0] += sh.Up
		v[1] += sh.Down
		v[2] += sh.AllTime
		shareByKey[k] = v
	}
	for key, total := range totalByKey {
		v := shareByKey[key]
		pooledUp += max64(total.Up-v[0], 0)
		pooledDown += max64(total.Down-v[1], 0)
		pooledAll += max64(total.AllTime-v[2], 0)
	}

	// Accounts the accounts layer never took up (no membership rows) keep the
	// legacy rendering: their whole total under their home inbound.
	for key, total := range totalByKey {
		if attributed[key] || total.InboundId == 0 {
			continue
		}
		row := byInbound[total.InboundId]
		if row == nil {
			row = &ResellerInboundUsage{InboundId: total.InboundId}
			byInbound[total.InboundId] = row
			clientsOn[total.InboundId] = map[string]bool{}
			servedKeys[total.InboundId] = map[string]bool{}
		}
		row.Up += total.Up
		row.Down += total.Down
		row.AllTime += total.AllTime
		if !clientsOn[total.InboundId][key] {
			clientsOn[total.InboundId][key] = true
			row.Clients++
		}
		servedKeys[total.InboundId][key] = true
		// These bytes ARE attributed now (to the home inbound, as the legacy
		// rendering does), so they must leave the pool or they would be
		// counted twice. Recompute by shrinking the pool by what the shares
		// could not explain is wrong here; instead the pool was computed from
		// totals minus membership shares, and this account had no shares, so
		// its whole total sits in the pool. Take it back out.
		pooledUp -= total.Up
		pooledDown -= total.Down
		pooledAll -= total.AllTime
	}
	if pooledUp < 0 {
		pooledUp = 0
	}
	if pooledDown < 0 {
		pooledDown = 0
	}
	if pooledAll < 0 {
		pooledAll = 0
	}

	// The pool belongs to no one inbound: it is shown, flagged, on every
	// Xray-native inbound serving an owned account — the same rule the
	// inbounds page renders by (mayHoldCoreTraffic), so the two agree.
	if pooledUp+pooledDown+pooledAll > 0 {
		for _, row := range byInbound {
			if !mayHoldCoreTraffic(row.Protocol) {
				continue
			}
			row.Up += pooledUp
			row.Down += pooledDown
			row.AllTime += pooledAll
			row.Shared = true
		}
		// An owned account with no membership on a core-counted inbound has
		// no row to carry its share of the pool; those bytes stay in the
		// report totals above, which is where they are counted.
	}

	// Inbound display fields, one query for the set the report names.
	if len(byInbound) > 0 {
		ids := make([]int, 0, len(byInbound))
		for id := range byInbound {
			ids = append(ids, id)
		}
		var inbounds []*model.Inbound
		if err := db.Model(&model.Inbound{}).Select("id", "remark", "protocol", "port").
			Where("id IN (?)", ids).Find(&inbounds).Error; err != nil {
			return nil, err
		}
		for _, ib := range inbounds {
			if row := byInbound[ib.Id]; row != nil {
				row.Remark = ib.Remark
				row.Protocol = ib.Protocol
				row.Port = ib.Port
			}
		}
		rows := make([]ResellerInboundUsage, 0, len(byInbound))
		for _, row := range byInbound {
			rows = append(rows, *row)
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].InboundId < rows[j].InboundId })
		report.PerInbound = rows
	}

	daily, has, err := s.dailyUsage(user.Id, 30)
	if err != nil {
		return nil, err
	}
	report.Daily = daily
	report.HasDaily = has
	return report, nil
}

// ownedEmailList is OwnedEmails as a slice, for callers that iterate rather
// than test membership.
func (s *ResellerService) ownedEmailList(userId int) ([]string, error) {
	var emails []string
	err := database.GetDB().Model(&model.ResellerClient{}).
		Where("user_id = ?", userId).Pluck("email", &emails).Error
	return emails, err
}

// dailyUsage returns the last `days` days of snapshot points, oldest first,
// each with its usage diffed against the previous snapshot (including one
// from just before the window, so the first visible day still has a figure).
func (s *ResellerService) dailyUsage(userId int, days int) ([]ResellerDailyPoint, bool, error) {
	now := time.Now()
	today := startOfDay(now)
	since := today.AddDate(0, 0, -days) // one extra day back: the diff base
	var rows []model.ResellerDailyUsage
	err := database.GetDB().Model(&model.ResellerDailyUsage{}).
		Where("reseller_user_id = ? AND day >= ?", userId, since.Unix()).
		Order("day asc").Find(&rows).Error
	if err != nil {
		return nil, false, err
	}
	if len(rows) == 0 {
		return []ResellerDailyPoint{}, false, nil
	}
	windowStart := today.AddDate(0, 0, -(days - 1)).Unix()
	out := make([]ResellerDailyPoint, 0, len(rows))
	for i, r := range rows {
		if r.Day < windowStart {
			continue // the diff base, not a visible day
		}
		used := int64(-1)
		if i > 0 {
			used = r.AllTimeBytes - rows[i-1].AllTimeBytes
			if used < 0 {
				used = 0
			}
		}
		out = append(out, ResellerDailyPoint{Day: r.Day, AllTimeBytes: r.AllTimeBytes, UsedBytes: used})
	}
	return out, true, nil
}

// startOfDay is the local start of t's day, the snapshot key. Local, because
// "today" for an operator's daily report is their day, and the panel and its
// operator share a server clock.
func startOfDay(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, t.Location())
}

// SnapshotDailyUsage records today's cumulative owned-usage figure for every
// reseller. Called by the traffic job after each successful fold; the write
// is an upsert of today's row, so the tick rate costs one small update per
// reseller and the series gains a point per day, not per tick.
//
// Best-effort by design, like the per-inbound breakdown it sits beside: a
// failed snapshot loses resolution in a report, never bytes from a bill, so
// it logs and moves on rather than failing the tick that called it.
func (s *ResellerService) SnapshotDailyUsage() {
	db := database.GetDB()
	if db == nil {
		return
	}
	day := startOfDay(time.Now()).Unix()

	var profiles []model.ResellerProfile
	if err := db.Model(&model.ResellerProfile{}).Select("user_id").Find(&profiles).Error; err != nil {
		logger.Warning("reseller daily usage snapshot: cannot list resellers: ", err)
		return
	}
	if len(profiles) == 0 {
		return
	}
	// One aggregate over every reseller's owned accounts.
	type sumRow struct {
		UserId  int
		AllTime int64
	}
	var sums []sumRow
	if err := db.Table("reseller_clients").
		Select("reseller_clients.user_id AS user_id, COALESCE(SUM(client_traffics.all_time), 0) AS all_time").
		Joins("LEFT JOIN client_traffics ON LOWER(TRIM(client_traffics.email)) = LOWER(TRIM(reseller_clients.email))").
		Group("reseller_clients.user_id").Scan(&sums).Error; err != nil {
		logger.Warning("reseller daily usage snapshot: cannot total owned usage: ", err)
		return
	}
	byUser := make(map[int]int64, len(sums))
	for _, r := range sums {
		byUser[r.UserId] = r.AllTime
	}
	for _, p := range profiles {
		row := &model.ResellerDailyUsage{
			ResellerUserId: p.UserId,
			Day:            day,
			AllTimeBytes:   byUser[p.UserId],
		}
		err := db.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "reseller_user_id"}, {Name: "day"}},
			DoUpdates: clause.AssignmentColumns([]string{"all_time_bytes"}),
		}).Create(row).Error
		if err != nil {
			logger.Warning("reseller daily usage snapshot: cannot write reseller ", p.UserId, ": ", err)
		}
	}
}
