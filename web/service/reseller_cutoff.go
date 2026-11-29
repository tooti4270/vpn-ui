package service

import (
	"encoding/json"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
)

// --- auto-cutoff (phase 1.4) ----------------------------------------------------
//
// Rebecca's lifecycle worker, in this panel's shape: a reseller who has
// expired, or who has spent their whole balance while accounts are still
// live, is cut off automatically — login disabled, every live account they
// own switched off — and restored automatically when an admin tops the
// balance up or extends the expiry. The state lives on the profile
// (AutoDisabled / AutoDisabledReason / CutoffClients / CutoffHadLogin) so
// the worker is idempotent across ticks and restarts: what it did is read
// back from the row, never remembered in memory.
//
// The client switch is AccountService.SetMembershipEnable — the exact
// service call the per-inbound switch in the UI posts to — applied to every
// inbound serving the account. It re-projects settings.clients, which is
// what both config renders read: the local core's GetXrayConfig drops an
// entry whose enable reads false, and a node's render does the same, with
// the node drift heal (NodeService.ReconcileNodes, on the traffic job's
// tick) re-pushing the changed config. No node-specific code lives here.
// Locally, a membership change only reaches the RUNNING core on a restart,
// which the controllers request through reconcileForInbounds; the worker
// requests the same restart through XrayService.SetToNeedRestart whenever
// a tick changed any membership.
//
// An admin manually enabling or disabling an AutoDisabled reseller is left
// exactly as the existing update path leaves it: the worker does not fight
// the admin within the tick, it only re-evaluates the profile's cutoff
// state on the next one (a still-cutoff-worthy reseller stays AutoDisabled;
// the restore fires only when the balance/expiry condition clears).

// The two reasons a cutoff fires, stored on the profile and in the history
// detail so the list badge and the audit row can say which one it was.
const (
	CutoffReasonExpired   = "expired"
	CutoffReasonExhausted = "exhausted"
)

// liveOwnedEmails is the set of accounts this reseller owns that are
// switched on somewhere: distinct owned emails whose settings entry reads
// enable=true on at least one inbound serving them, in the ledger's own
// spelling.
//
// The settings entry is the figure to read, for the reason
// ActiveClientCount documents: the entry carries the AND of the account's
// own flag and the per-inbound membership switch, and it is what every
// enforcement path downstream reads. Settings that will not parse prove
// nothing enabled, so that inbound is skipped.
func (s *ResellerService) liveOwnedEmails(userId int) ([]string, error) {
	db := database.GetDB()
	var emails []string
	if err := db.Model(&model.ResellerClient{}).
		Where("user_id = ?", userId).Pluck("email", &emails).Error; err != nil {
		return nil, err
	}
	if len(emails) == 0 {
		return nil, nil
	}
	ids, err := servingInboundIds(db, emails...)
	if err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, nil
	}
	var inbounds []*model.Inbound
	if err := db.Model(&model.Inbound{}).Select("id", "settings").
		Where("id IN (?)", ids).Find(&inbounds).Error; err != nil {
		return nil, err
	}
	active := map[string]bool{}
	for _, inbound := range inbounds {
		clients, ok := parseSettingsClients(inbound.Settings)
		if !ok {
			continue
		}
		for _, entry := range clients {
			if on, _ := entry["enable"].(bool); !on {
				continue
			}
			if email, _ := entry["email"].(string); email != "" {
				active[emailKey(email)] = true
			}
		}
	}
	out := make([]string, 0, len(emails))
	seen := map[string]bool{}
	for _, email := range emails {
		key := emailKey(email)
		if seen[key] {
			continue
		}
		seen[key] = true
		if active[key] {
			out = append(out, email)
		}
	}
	return out, nil
}

// cutoffReason reports whether a reseller who is NOT already cut off should
// be, and why. Expiry needs nothing else: an expired reseller is out even
// with no live accounts, because their login must close too. Exhaustion is
// narrower by design — a limited reseller whose balance is spent but who
// holds no live account has nothing running to cut, and cutting them would
// also arm a restore that re-enables a login an admin may have switched
// off for unrelated reasons; the create path already refuses them new
// sales, so the worker only acts when there is something to switch off.
func (s *ResellerService) cutoffReason(p model.ResellerProfile, now time.Time) (string, bool, error) {
	if IsExpired(p, now) {
		return CutoffReasonExpired, true, nil
	}
	if !p.Unlimited && p.AllowanceBytes > 0 && AvailableBytes(p) <= 0 {
		live, err := s.liveOwnedEmails(p.UserId)
		if err != nil {
			return "", false, err
		}
		if len(live) > 0 {
			return CutoffReasonExhausted, true, nil
		}
	}
	return "", false, nil
}

// cutoffRestoreReady reports whether a cut-off reseller may come back. It
// is deliberately NOT the negation of cutoffReason: that one asks about
// live accounts, and after a cutoff the reseller's accounts are all off by
// construction, so an exhaustion cutoff would read as "no longer worthy"
// on the very next tick and flap. The restore asks about the BALANCE and
// the EXPIRY only — the two things an admin actually fixes.
func cutoffRestoreReady(p model.ResellerProfile, now time.Time) bool {
	if IsExpired(p, now) {
		return false
	}
	return p.Unlimited || p.AllowanceBytes == 0 || AvailableBytes(p) > 0
}

// EvaluateCutoffs runs one cutoff/restore evaluation over every reseller.
// It is the whole worker minus the clock: the cron job calls it with
// time.Now(), tests call it with the moment they are simulating.
//
// Per-reseller failures are logged and skipped, never returned: one broken
// profile must not leave every other reseller unevaluated. Only failing to
// list the profiles at all is returned, as there is nothing to evaluate.
func (s *ResellerService) EvaluateCutoffs(now time.Time) error {
	db := database.GetDB()
	var profiles []model.ResellerProfile
	if err := db.Model(&model.ResellerProfile{}).Order("user_id asc").Find(&profiles).Error; err != nil {
		return err
	}
	changed := false
	for _, profile := range profiles {
		user := &model.User{}
		if err := db.Model(model.User{}).Where("id = ?", profile.UserId).First(user).Error; err != nil {
			logger.Warning("reseller cutoff: loading user ", profile.UserId, " failed: ", err)
			continue
		}
		if !user.IsReseller {
			continue
		}
		var err error
		if profile.AutoDisabled {
			if cutoffRestoreReady(profile, now) {
				err = s.restoreCutoff(user, &profile)
				changed = changed || err == nil
			}
		} else {
			var reason string
			var worthy bool
			reason, worthy, err = s.cutoffReason(profile, now)
			if err == nil && worthy {
				err = s.applyCutoff(user, &profile, reason)
				changed = changed || err == nil
			}
		}
		if err != nil {
			logger.Warning("reseller cutoff: evaluating reseller ", profile.UserId, " failed: ", err)
		}
	}
	if changed {
		// A membership the worker flipped only reaches the running local
		// core on a restart; see the section comment. Node inbounds need
		// nothing here: their drift heal re-renders from the same settings.
		var xrayService XrayService
		xrayService.SetToNeedRestart()
	}
	return nil
}

// applyCutoff disables a cutoff-worthy reseller: their login (when it was
// on) and every live account they own, recording exactly what it disabled
// on the profile so restoreCutoff can undo precisely that set.
func (s *ResellerService) applyCutoff(user *model.User, profile *model.ResellerProfile, reason string) error {
	db := database.GetDB()
	live, err := s.liveOwnedEmails(user.Id)
	if err != nil {
		return err
	}
	var accountService AccountService
	disabled := make([]string, 0, len(live))
	for _, email := range live {
		ids, err := servingInboundIds(db, email)
		if err != nil {
			logger.Warning("reseller cutoff: resolving inbounds for ", email, " failed: ", err)
			continue
		}
		ok := true
		for _, id := range ids {
			if _, err := accountService.SetMembershipEnable(email, id, false); err != nil {
				logger.Warning("reseller cutoff: disabling ", email, " on inbound ", id, " failed: ", err)
				ok = false
				break
			}
		}
		if ok {
			disabled = append(disabled, email)
		}
	}

	hadLogin := user.Enable
	if hadLogin {
		if err := db.Model(model.User{}).Where("id = ?", user.Id).
			Update("enable", false).Error; err != nil {
			return err
		}
	}
	recorded, err := json.Marshal(disabled)
	if err != nil {
		return err
	}
	if err := db.Model(&model.ResellerProfile{}).Where("user_id = ?", user.Id).
		Updates(map[string]any{
			"auto_disabled":        true,
			"auto_disabled_reason": reason,
			"cutoff_clients":       string(recorded),
			"cutoff_had_login":     hadLogin,
		}).Error; err != nil {
		return err
	}
	s.logTransaction(user.Id, 0, ResellerTxCutoff, 0, detailJSON(map[string]any{
		"reason":        reason,
		"clients":       disabled,
		"loginDisabled": hadLogin,
	}))
	return nil
}

// restoreCutoff undoes a cutoff whose reason has cleared: it re-enables
// exactly the accounts applyCutoff recorded (accounts deleted meanwhile are
// skipped — they resolve to no inbound), and the login only when the
// cutoff itself disabled it. Restoring the recorded set is the specified
// behavior even if an admin or the reseller manually flipped one of those
// accounts in between: the set is the worker's contract, and second-
// guessing it would leave accounts off that the balance says should run.
func (s *ResellerService) restoreCutoff(user *model.User, profile *model.ResellerProfile) error {
	db := database.GetDB()
	var recorded []string
	if profile.CutoffClients != "" {
		if err := json.Unmarshal([]byte(profile.CutoffClients), &recorded); err != nil {
			logger.Warning("reseller cutoff: reseller ", user.Id, " has an unreadable cutoff set: ", err)
			recorded = nil
		}
	}
	var accountService AccountService
	for _, email := range recorded {
		ids, err := servingInboundIds(db, email)
		if err != nil {
			logger.Warning("reseller cutoff: resolving inbounds for ", email, " failed: ", err)
			continue
		}
		for _, id := range ids {
			if _, err := accountService.SetMembershipEnable(email, id, true); err != nil {
				logger.Warning("reseller cutoff: restoring ", email, " on inbound ", id, " failed: ", err)
			}
		}
	}
	if profile.CutoffHadLogin && !user.Enable {
		if err := db.Model(model.User{}).Where("id = ?", user.Id).
			Update("enable", true).Error; err != nil {
			return err
		}
	}
	if err := db.Model(&model.ResellerProfile{}).Where("user_id = ?", user.Id).
		Updates(map[string]any{
			"auto_disabled":        false,
			"auto_disabled_reason": "",
			"cutoff_clients":       "",
			"cutoff_had_login":     false,
		}).Error; err != nil {
		return err
	}
	s.logTransaction(user.Id, 0, ResellerTxRestore, 0, detailJSON(map[string]any{
		"reason":  profile.AutoDisabledReason,
		"clients": recorded,
	}))
	return nil
}
