package service

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// The cutoff worker (phase 1.4) is the one place the panel switches a
// reseller and their customers off WITHOUT a human clicking anything, so
// these tests pin both directions: it fires exactly when it should, it
// records exactly what it disabled, and the restore undoes exactly that
// recording — no more (a manually-off account stays off, a manually-off
// login stays off) and no less.

// cutoffFixture is one reseller, one VLESS inbound, and the accounts the
// test names. The accounts layer is migrated, because SetMembershipEnable —
// the switch the worker flips — works on memberships.
type cutoffFixture struct {
	rs       *ResellerService
	admin    *model.User
	reseller *model.User
	inbound  *model.Inbound
	now      time.Time
}

func seedCutoffReseller(t *testing.T, profile model.ResellerProfile, clients []map[string]any, owned ...string) *cutoffFixture {
	t.Helper()
	accountSvc := newAccountsDB(t)
	db := database.GetDB()

	admin := &model.User{Username: "cut-admin", Password: "x", Enable: true, IsSuperAdmin: true}
	reseller := &model.User{Username: "cut-reseller", Password: "x", Enable: true, IsReseller: true}
	for _, u := range []*model.User{admin, reseller} {
		if err := db.Create(u).Error; err != nil {
			t.Fatalf("create user %s: %v", u.Username, err)
		}
	}
	profile.UserId = reseller.Id
	profile.CreatedBy = admin.Id
	if err := db.Create(&profile).Error; err != nil {
		t.Fatalf("create profile: %v", err)
	}
	inbound := seedInboundWithClients(t, model.VLESS, 47101, clients)
	for _, email := range owned {
		if err := db.Create(&model.ResellerClient{
			Email: email, InboundId: inbound.Id, UserId: reseller.Id,
		}).Error; err != nil {
			t.Fatalf("create ledger row for %s: %v", email, err)
		}
		if err := db.Create(&xray.ClientTraffic{
			InboundId: inbound.Id, Email: email, Enable: true,
		}).Error; err != nil {
			t.Fatalf("create traffic row for %s: %v", email, err)
		}
	}
	accountSvc.MigrationAccounts()
	return &cutoffFixture{
		rs: &ResellerService{}, admin: admin, reseller: reseller,
		inbound: inbound, now: time.Now(),
	}
}

func vlessClient(email string, enable bool) map[string]any {
	return map[string]any{
		"id": "3fa85f64-5717-4562-b3fc-2c963f66afa6", "email": email, "enable": enable,
	}
}

func (f *cutoffFixture) profile(t *testing.T) *model.ResellerProfile {
	t.Helper()
	p, err := f.rs.ProfileFor(f.reseller.Id)
	if err != nil {
		t.Fatalf("ProfileFor: %v", err)
	}
	return p
}

func (f *cutoffFixture) loginEnabled(t *testing.T) bool {
	t.Helper()
	u := &model.User{}
	if err := database.GetDB().Model(model.User{}).Where("id = ?", f.reseller.Id).First(u).Error; err != nil {
		t.Fatalf("read user: %v", err)
	}
	return u.Enable
}

func (f *cutoffFixture) entryEnabled(t *testing.T, email string) bool {
	t.Helper()
	for _, c := range readClients(t, f.inbound.Id) {
		if c["email"] == email {
			on, _ := c["enable"].(bool)
			return on
		}
	}
	t.Fatalf("no settings entry for %s", email)
	return false
}

func (f *cutoffFixture) historyTypes(t *testing.T) []string {
	t.Helper()
	var rows []model.ResellerTransaction
	if err := database.GetDB().Model(&model.ResellerTransaction{}).
		Where("reseller_user_id = ?", f.reseller.Id).Order("id asc").Find(&rows).Error; err != nil {
		t.Fatalf("read history: %v", err)
	}
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		// The worker's own rows are system rows (actor 0); an admin's
		// recharge between them keeps the admin as its actor.
		if (r.Type == ResellerTxCutoff || r.Type == ResellerTxRestore) && r.ActorUserId != 0 {
			t.Errorf("history row %s has actor %d, want 0 (system)", r.Type, r.ActorUserId)
		}
		out = append(out, r.Type)
	}
	return out
}

func (f *cutoffFixture) evaluate(t *testing.T) {
	t.Helper()
	if err := f.rs.EvaluateCutoffs(f.now); err != nil {
		t.Fatalf("EvaluateCutoffs: %v", err)
	}
}

// An expired reseller loses their login and every LIVE account; an account
// that was already off is not recorded, so a later restore cannot switch
// it on behind the admin's back.
func TestCutoffExpiredDisablesLoginAndLiveClients(t *testing.T) {
	f := seedCutoffReseller(t,
		model.ResellerProfile{AllowanceBytes: 100 * gb, ExpireAt: time.Now().Unix() - 60},
		[]map[string]any{vlessClient("live@x", true), vlessClient("off@x", false)},
		"live@x", "off@x")

	f.evaluate(t)

	if f.loginEnabled(t) {
		t.Error("login still enabled after expiry cutoff")
	}
	p := f.profile(t)
	if !p.AutoDisabled || p.AutoDisabledReason != CutoffReasonExpired {
		t.Fatalf("profile = autoDisabled %v reason %q, want true/%q", p.AutoDisabled, p.AutoDisabledReason, CutoffReasonExpired)
	}
	var recorded []string
	if err := json.Unmarshal([]byte(p.CutoffClients), &recorded); err != nil {
		t.Fatalf("CutoffClients is not a JSON array: %v", err)
	}
	if len(recorded) != 1 || recorded[0] != "live@x" {
		t.Errorf("recorded = %v, want exactly [live@x]", recorded)
	}
	if !p.CutoffHadLogin {
		t.Error("CutoffHadLogin = false, want true: the login was on when the cutoff fired")
	}
	if f.entryEnabled(t, "live@x") {
		t.Error("live@x still enabled on its inbound after cutoff")
	}
	if f.entryEnabled(t, "off@x") {
		t.Error("off@x was switched ON by the cutoff")
	}
	if got := f.historyTypes(t); len(got) != 1 || got[0] != ResellerTxCutoff {
		t.Errorf("history = %v, want [cutoff]", got)
	}
}

// Exhaustion cuts only when there is something live to cut.
func TestCutoffExhaustedWithLiveAccounts(t *testing.T) {
	f := seedCutoffReseller(t,
		model.ResellerProfile{AllowanceBytes: 10 * gb, SpentBytes: 10 * gb},
		[]map[string]any{vlessClient("live@x", true)},
		"live@x")

	f.evaluate(t)

	p := f.profile(t)
	if !p.AutoDisabled || p.AutoDisabledReason != CutoffReasonExhausted {
		t.Fatalf("profile = autoDisabled %v reason %q, want true/%q", p.AutoDisabled, p.AutoDisabledReason, CutoffReasonExhausted)
	}
	if f.entryEnabled(t, "live@x") {
		t.Error("live@x still enabled after exhaustion cutoff")
	}
}

func TestCutoffExhaustedWithoutLiveAccountsDoesNothing(t *testing.T) {
	f := seedCutoffReseller(t,
		model.ResellerProfile{AllowanceBytes: 10 * gb, SpentBytes: 10 * gb},
		[]map[string]any{vlessClient("off@x", false)},
		"off@x")

	f.evaluate(t)

	if p := f.profile(t); p.AutoDisabled {
		t.Error("cut off a reseller with no live accounts: nothing was running to cut")
	}
	if !f.loginEnabled(t) {
		t.Error("login disabled for a reseller who was never cut off")
	}
	if got := f.historyTypes(t); len(got) != 0 {
		t.Errorf("history = %v, want none", got)
	}
}

// An unlimited reseller has no balance to exhaust, however much they sold.
func TestCutoffUnlimitedIsNeverExhausted(t *testing.T) {
	f := seedCutoffReseller(t,
		model.ResellerProfile{Unlimited: true, SpentBytes: 1 << 50},
		[]map[string]any{vlessClient("live@x", true)},
		"live@x")

	f.evaluate(t)

	if p := f.profile(t); p.AutoDisabled {
		t.Error("unlimited reseller was cut off for exhaustion")
	}
	if !f.entryEnabled(t, "live@x") {
		t.Error("unlimited reseller's account was switched off")
	}
}

// The full round trip: cutoff, recharge (which must work on a disabled
// reseller — the restore path depends on it), next evaluation restores the
// login and exactly the recorded accounts. A second live account deleted
// while cut off is skipped, not resurrected and not an error.
func TestCutoffRestoreAfterRecharge(t *testing.T) {
	f := seedCutoffReseller(t,
		model.ResellerProfile{AllowanceBytes: 10 * gb, SpentBytes: 10 * gb},
		[]map[string]any{vlessClient("live@x", true), vlessClient("gone@x", true), vlessClient("off@x", false)},
		"live@x", "gone@x", "off@x")

	f.evaluate(t)
	if p := f.profile(t); !p.AutoDisabled {
		t.Fatal("setup: reseller was not cut off")
	}

	// gone@x is deleted while the reseller is cut off.
	if err := database.GetDB().Where("id = ?", f.inbound.Id).Delete(&model.Inbound{}).Error; err != nil {
		t.Fatalf("delete inbound: %v", err)
	}
	// Rebuild the inbound shape for live@x/off@x on a fresh inbound so the
	// restore has somewhere real to land: same settings the cutoff left.
	// (The deleted inbound took its settings with it, so re-seed and
	// re-migrate, with the entries in their cut-off state.)
	f.inbound = seedInboundWithClients(t, model.VLESS, 47102, []map[string]any{
		vlessClient("live@x", false), vlessClient("off@x", false),
	})
	var accountSvc AccountService
	accountSvc.MigrationAccounts()

	if err := f.rs.Recharge(f.admin, f.reseller.Id, 5*gb); err != nil {
		t.Fatalf("Recharge on a cut-off reseller: %v", err)
	}
	f.evaluate(t)

	p := f.profile(t)
	if p.AutoDisabled || p.AutoDisabledReason != "" || p.CutoffClients != "" {
		t.Errorf("profile after restore = %+v, want the cutoff state cleared", p)
	}
	if !f.loginEnabled(t) {
		t.Error("login not restored after recharge")
	}
	if !f.entryEnabled(t, "live@x") {
		t.Error("live@x not re-enabled by the restore")
	}
	if f.entryEnabled(t, "off@x") {
		t.Error("off@x was manually off before the cutoff and the restore switched it on")
	}
	got := f.historyTypes(t)
	want := []string{ResellerTxCutoff, ResellerTxRecharge, ResellerTxRestore}
	if len(got) != len(want) {
		t.Fatalf("history = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("history[%d] = %s, want %s (full: %v)", i, got[i], want[i], got)
		}
	}
}

// A reseller whose login an admin had ALREADY disabled is still cut off
// when they expire or run dry — but the restore must not hand the login
// back: the cutoff never took it, so it is not the cutoff's to return.
func TestCutoffRestoreKeepsManuallyDisabledLoginOff(t *testing.T) {
	f := seedCutoffReseller(t,
		model.ResellerProfile{AllowanceBytes: 10 * gb, SpentBytes: 10 * gb},
		[]map[string]any{vlessClient("live@x", true)},
		"live@x")
	if err := database.GetDB().Model(model.User{}).Where("id = ?", f.reseller.Id).
		Update("enable", false).Error; err != nil {
		t.Fatalf("manually disable login: %v", err)
	}

	f.evaluate(t)
	p := f.profile(t)
	if !p.AutoDisabled {
		t.Fatal("manually-disabled reseller was not cut off when exhausted")
	}
	if p.CutoffHadLogin {
		t.Error("CutoffHadLogin = true, want false: the login was already off")
	}

	if err := f.rs.Recharge(f.admin, f.reseller.Id, 5*gb); err != nil {
		t.Fatalf("Recharge: %v", err)
	}
	f.evaluate(t)

	if f.loginEnabled(t) {
		t.Error("restore re-enabled a login an admin had disabled by hand")
	}
	if !f.entryEnabled(t, "live@x") {
		t.Error("restore did not re-enable the recorded account")
	}
}

// A reseller who was never cut off is never "restored": a manual disable
// with a healthy balance is none of the worker's business.
func TestCutoffLeavesManualDisableAlone(t *testing.T) {
	f := seedCutoffReseller(t,
		model.ResellerProfile{AllowanceBytes: 10 * gb},
		[]map[string]any{vlessClient("live@x", true)},
		"live@x")
	if err := database.GetDB().Model(model.User{}).Where("id = ?", f.reseller.Id).
		Update("enable", false).Error; err != nil {
		t.Fatalf("manually disable login: %v", err)
	}

	f.evaluate(t)

	if p := f.profile(t); p.AutoDisabled {
		t.Error("healthy reseller was marked AutoDisabled")
	}
	if f.loginEnabled(t) {
		t.Error("manually disabled login was switched on by the worker")
	}
	if !f.entryEnabled(t, "live@x") {
		t.Error("healthy reseller's account was switched off")
	}
}

// Evaluating twice changes nothing the second time: no second history row,
// no re-disable, no flap.
func TestCutoffIsIdempotent(t *testing.T) {
	f := seedCutoffReseller(t,
		model.ResellerProfile{AllowanceBytes: 100 * gb, ExpireAt: time.Now().Unix() - 60},
		[]map[string]any{vlessClient("live@x", true)},
		"live@x")

	f.evaluate(t)
	f.evaluate(t)

	if got := f.historyTypes(t); len(got) != 1 || got[0] != ResellerTxCutoff {
		t.Errorf("history = %v, want exactly one cutoff row", got)
	}
	if p := f.profile(t); !p.AutoDisabled {
		t.Error("second evaluation cleared the cutoff")
	}
}

// Extending the expiry through UpdateReseller must work on a cut-off
// reseller, must not clear the worker's internal state (the restore still
// has to be the worker's to do), and the next evaluation then restores.
func TestCutoffRestoreAfterExpiryExtension(t *testing.T) {
	f := seedCutoffReseller(t,
		model.ResellerProfile{AllowanceBytes: 100 * gb, ExpireAt: time.Now().Unix() - 60},
		[]map[string]any{vlessClient("live@x", true)},
		"live@x")

	f.evaluate(t)
	if p := f.profile(t); !p.AutoDisabled {
		t.Fatal("setup: reseller was not cut off")
	}

	err := f.rs.UpdateReseller(f.admin, f.reseller.Id, ResellerSpec{
		Username:    "cut-reseller",
		Enable:      false, // the form carries the login as the cutoff left it
		AllowanceGB: 0,
		ExpireAt:    time.Now().Unix() + 3600,
		InboundIds:  []int{f.inbound.Id},
	})
	if err != nil {
		t.Fatalf("UpdateReseller on a cut-off reseller: %v", err)
	}
	if p := f.profile(t); !p.AutoDisabled {
		t.Fatal("UpdateReseller cleared the worker's AutoDisabled state")
	}

	f.evaluate(t)
	if p := f.profile(t); p.AutoDisabled {
		t.Error("reseller still cut off after the expiry was extended")
	}
	if !f.loginEnabled(t) {
		t.Error("login not restored after the expiry extension")
	}
	if !f.entryEnabled(t, "live@x") {
		t.Error("account not restored after the expiry extension")
	}
}
