package service

import (
	"encoding/json"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
)

// --- transaction history --------------------------------------------------------
//
// The history is a record OF the ledger, not part of it: a failed history
// write is logged and swallowed, never allowed to fail the recharge, edit or
// delete it describes. An audit trail that can block the operation it audits
// would be deleted by the first operator it inconvenienced.

const (
	ResellerTxCreate      = "create"
	ResellerTxRecharge    = "recharge"
	ResellerTxLimitChange = "limit_change"
	ResellerTxDelete      = "delete"
	ResellerTxLowBalance  = "low_balance"
	ResellerTxCutoff      = "cutoff"
	ResellerTxRestore     = "restore"
	// ResellerTxSiloChange records a per-inbound silo add/update/delete
	// (phase 2.2), with the silo's fields in the detail snapshot.
	ResellerTxSiloChange = "silo_change"
	// ResellerTxSale is a committed positive charge (client create, top-up,
	// paid reset): the only row type that carries MoneyAmount (phase 2.7).
	ResellerTxSale = "sale"
	// ResellerTxSubFund records a parent reseller funding one of its
	// sub-resellers (phase 2.5): written on the PARENT's history with a
	// negative DeltaBytes for money carved out (a positive one is a
	// clawback coming back). The sub's own side of the same movement is a
	// "create" / "recharge" row, like an admin funding a top-level
	// reseller.
	ResellerTxSubFund = "sub_fund"
	// ResellerTxSubRecover records the delete-time settlement landing back
	// on a parent (phase 2.5): the un-burned part of a deleted sub's
	// allowance returning to the parent's available balance, as a positive
	// DeltaBytes on the parent's history.
	ResellerTxSubRecover = "sub_recover"
)

// logTransaction appends one history row. Errors go to the panel log and are
// otherwise swallowed (see the section comment).
func (s *ResellerService) logTransaction(resellerUserId, actorUserId int, typ string, deltaBytes int64, detail string) {
	row := &model.ResellerTransaction{
		ResellerUserId: resellerUserId,
		ActorUserId:    actorUserId,
		Type:           typ,
		DeltaBytes:     deltaBytes,
		Detail:         detail,
		CreatedAt:      time.Now().Unix(),
	}
	if err := database.GetDB().Create(row).Error; err != nil {
		logger.Warning("reseller history: cannot record ", typ, " for reseller ", resellerUserId, ": ", err)
	}
}

// detailJSON renders a history Detail snapshot. A snapshot that will not
// marshal degrades to an empty detail rather than failing anything: the row
// itself (type, actor, time) is the load-bearing part.
func detailJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

// ResellerTransactionView is one history row as the history modal shows it:
// the stored row plus the actor's username, resolved here so the browser
// never has to join ids to names itself.
type ResellerTransactionView struct {
	Id             int     `json:"id"`
	ResellerUserId int     `json:"resellerUserId"`
	ActorUserId    int     `json:"actorUserId"`
	ActorUsername  string  `json:"actorUsername"`
	Type           string  `json:"type"`
	DeltaBytes     int64   `json:"deltaBytes"`
	MoneyAmount    float64 `json:"moneyAmount"`
	Detail         string  `json:"detail"`
	CreatedAt      int64   `json:"createdAt"`
}

// HistoryFor returns a reseller's transaction history, newest first. Scoped
// by manageable(), like every other reseller endpoint: a non-creator admin
// gets ErrResellerNotFound, not a forbidden.
func (s *ResellerService) HistoryFor(caller *model.User, id int) ([]ResellerTransactionView, error) {
	if _, _, err := s.manageable(caller, id); err != nil {
		return nil, err
	}
	return s.historyViews(id, 200)
}

// historyViews is HistoryFor's query without the scoping: the last `limit`
// history rows for a reseller, newest first, with actor usernames resolved.
// Callers must have scoped the reseller themselves (HistoryFor via
// manageable, the sales dashboard via ResellerDashboardFor).
func (s *ResellerService) historyViews(id int, limit int) ([]ResellerTransactionView, error) {
	db := database.GetDB()
	var rows []model.ResellerTransaction
	if err := db.Model(&model.ResellerTransaction{}).
		Where("reseller_user_id = ?", id).
		Order("created_at desc, id desc").Limit(limit).Find(&rows).Error; err != nil {
		return nil, err
	}
	actorIds := map[int]bool{}
	for _, r := range rows {
		actorIds[r.ActorUserId] = true
	}
	names := map[int]string{}
	if len(actorIds) > 0 {
		ids := make([]int, 0, len(actorIds))
		for id := range actorIds {
			ids = append(ids, id)
		}
		var users []*model.User
		if err := db.Model(model.User{}).Select("id", "username").
			Where("id IN (?)", ids).Find(&users).Error; err != nil {
			return nil, err
		}
		for _, u := range users {
			names[u.Id] = u.Username
		}
	}
	out := make([]ResellerTransactionView, 0, len(rows))
	for _, r := range rows {
		out = append(out, ResellerTransactionView{
			Id: r.Id, ResellerUserId: r.ResellerUserId,
			ActorUserId: r.ActorUserId, ActorUsername: names[r.ActorUserId],
			Type: r.Type, DeltaBytes: r.DeltaBytes, MoneyAmount: r.MoneyAmount, Detail: r.Detail,
			CreatedAt: r.CreatedAt,
		})
	}
	return out, nil
}

// --- low-balance warning --------------------------------------------------------

// availablePercent is a profile's available balance as a whole percent of its
// allowance, and whether the question is meaningful at all. It is not for an
// unlimited reseller (no balance to run out of), a zero allowance (nothing to
// take a percent of), or a threshold of 0 (the warning is switched off).
func availablePercent(p model.ResellerProfile) (int64, bool) {
	if p.Unlimited || p.AllowanceBytes <= 0 || p.LowBalancePercent <= 0 {
		return 0, false
	}
	return AvailableBytes(p) * 100 / p.AllowanceBytes, true
}

// IsLowBalance reports whether a profile is CURRENTLY below its warning
// threshold. This is the resellers list badge: a state, not an event.
func IsLowBalance(p model.ResellerProfile) bool {
	pct, ok := availablePercent(p)
	return ok && pct < int64(p.LowBalancePercent)
}

// noteLowBalanceCrossing records a low_balance history row when a balance
// change moved a reseller from at-or-above their threshold to below it.
//
// The before/after comparison is what makes it fire exactly once per
// crossing: while the balance stays below the threshold every later charge
// has before < threshold too, so nothing more is written, and a recharge that
// lifts the balance back above the threshold re-arms it — the next drop
// crosses again and is recorded again. No "already warned" flag exists to get
// out of sync with the balance it describes.
func (s *ResellerService) noteLowBalanceCrossing(resellerUserId, actorUserId int, before, after model.ResellerProfile) {
	beforePct, bok := availablePercent(before)
	afterPct, aok := availablePercent(after)
	if !bok || !aok {
		return
	}
	threshold := int64(after.LowBalancePercent)
	if beforePct < threshold || afterPct >= threshold {
		return
	}
	s.logTransaction(resellerUserId, actorUserId, ResellerTxLowBalance, 0, detailJSON(map[string]any{
		"availablePercent": afterPct,
		"thresholdPercent": after.LowBalancePercent,
		"availableBytes":   AvailableBytes(after),
		"allowanceBytes":   after.AllowanceBytes,
	}))
}

// checkLowBalanceCrossing re-reads a reseller's profile after a balance move
// and records a crossing against the profile captured before it. Used by the
// reservation paths, which move SpentBytes inside a transaction and so cannot
// know the after-state until it has committed. A profile that will not load
// skips the check: the warning is advisory, the charge is not.
func (s *ResellerService) checkLowBalanceCrossing(resellerUserId, actorUserId int, before *model.ResellerProfile) {
	if before == nil {
		return
	}
	after, err := s.ProfileFor(resellerUserId)
	if err != nil {
		return
	}
	s.noteLowBalanceCrossing(resellerUserId, actorUserId, *before, *after)
}

// profileBefore snapshots a reseller's profile ahead of a balance move, for
// checkLowBalanceCrossing. Nil when it will not load, which disables the
// check rather than failing the move.
func (s *ResellerService) profileBefore(userId int) *model.ResellerProfile {
	p, err := s.ProfileFor(userId)
	if err != nil {
		return nil
	}
	return p
}
