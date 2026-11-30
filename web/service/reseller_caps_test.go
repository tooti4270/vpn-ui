package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// The phase-1 caps: MaxClients (1.1), MaxCreateGB (1.2) and the reseller's own
// expiry (1.3). Each is an admin-set lever on ResellerProfile, and each is
// tested the way a reseller would try to walk around it.

// seedCapsReseller builds a reseller with the given profile on a fresh DB.
func seedCapsReseller(t *testing.T, profile model.ResellerProfile) *model.User {
	t.Helper()
	newInboundDB(t)
	db := database.GetDB()
	reseller := &model.User{Username: "capped", Password: "x", Enable: true, IsReseller: true}
	if err := db.Create(reseller).Error; err != nil {
		t.Fatalf("create reseller: %v", err)
	}
	profile.UserId = reseller.Id
	if err := db.Create(&profile).Error; err != nil {
		t.Fatalf("create profile: %v", err)
	}
	return reseller
}

// capClient is one settings entry to seed: an account, on or off.
type capClient struct {
	email  string
	enable bool
}

// seedCapsInbound builds one inbound whose settings hold exactly these
// clients, with the enable flags as given: the settings entry is what
// ActiveClientCount reads, so the fixture has to control it directly.
func seedCapsInbound(t *testing.T, port int, clients ...capClient) *model.Inbound {
	t.Helper()
	entries := make([]map[string]any, 0, len(clients))
	for _, c := range clients {
		entries = append(entries, map[string]any{
			"id": "uuid-" + c.email, "email": c.email, "enable": c.enable,
			"totalGB": float64(gb),
		})
	}
	raw, err := json.Marshal(map[string]any{"clients": entries})
	if err != nil {
		t.Fatalf("marshal settings: %v", err)
	}
	inbound := &model.Inbound{
		UserId: 1, Tag: fmt.Sprintf("inbound-%d", port), Port: port,
		Protocol: model.VMESS, Enable: true, Settings: string(raw),
	}
	if err := database.GetDB().Create(inbound).Error; err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	return inbound
}

// ownCapsAccount records that the reseller sold this account.
func ownCapsAccount(t *testing.T, resellerId, inboundId int, email string) {
	t.Helper()
	if err := database.GetDB().Create(&model.ResellerClient{
		Email: email, InboundId: inboundId, UserId: resellerId, ChargedBytes: gb,
	}).Error; err != nil {
		t.Fatalf("create ownership row %s: %v", email, err)
	}
}

// capsCreateBody is a one-client create request for a fresh email.
func capsCreateBody(email string) *model.Inbound {
	raw, err := json.Marshal(map[string]any{"clients": []any{map[string]any{
		"email": email, "totalGB": float64(gb), "enable": true,
	}}})
	if err != nil {
		panic(err)
	}
	return &model.Inbound{Id: 1, Settings: string(raw)}
}

func capsSpent(t *testing.T, resellerId int) int64 {
	t.Helper()
	var p model.ResellerProfile
	if err := database.GetDB().Model(&model.ResellerProfile{}).
		Where("user_id = ?", resellerId).First(&p).Error; err != nil {
		t.Fatalf("read profile: %v", err)
	}
	return p.SpentBytes
}

// --- 1.1 MaxClients -------------------------------------------------------------

// At the cap, the (N+1)th create is refused BEFORE anything is priced or
// reserved: no charge, no ownership row for the account that never happened.
func TestMaxClientsBlocksCreateAtCap(t *testing.T) {
	reseller := seedCapsReseller(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, MaxClients: 2,
	})
	inbound := seedCapsInbound(t, 42001,
		capClient{"one", true}, capClient{"two", true})
	ownCapsAccount(t, reseller.Id, inbound.Id, "one")
	ownCapsAccount(t, reseller.Id, inbound.Id, "two")

	rs := &ResellerService{}
	if _, err := rs.PrepareClientCreate(reseller, capsCreateBody("three")); !errors.Is(err, ErrTooManyClients) {
		t.Fatalf("err = %v; want ErrTooManyClients", err)
	}
	if spent := capsSpent(t, reseller.Id); spent != 0 {
		t.Errorf("SpentBytes = %d; a refused create must not charge", spent)
	}
	var rows int64
	database.GetDB().Model(&model.ResellerClient{}).Where("email = ?", "three").Count(&rows)
	if rows != 0 {
		t.Error("an ownership row was written for the refused create")
	}
}

// Under the cap the create runs exactly as it always has.
func TestMaxClientsAllowsCreateUnderCap(t *testing.T) {
	reseller := seedCapsReseller(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, MaxClients: 2,
	})
	inbound := seedCapsInbound(t, 42002, capClient{"one", true})
	ownCapsAccount(t, reseller.Id, inbound.Id, "one")

	rs := &ResellerService{}
	ticket, err := rs.PrepareClientCreate(reseller, capsCreateBody("two"))
	if err != nil {
		t.Fatalf("PrepareClientCreate under the cap: %v", err)
	}
	if !ticket.Active {
		t.Error("the create under the cap must reserve as usual")
	}
}

// Cap 0 is the pre-feature behaviour: no limit at all.
func TestMaxClientsZeroMeansNoCap(t *testing.T) {
	reseller := seedCapsReseller(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, MaxClients: 0,
	})
	inbound := seedCapsInbound(t, 42003,
		capClient{"one", true}, capClient{"two", true}, capClient{"three", true})
	for _, email := range []string{"one", "two", "three"} {
		ownCapsAccount(t, reseller.Id, inbound.Id, email)
	}

	rs := &ResellerService{}
	if _, err := rs.PrepareClientCreate(reseller, capsCreateBody("four")); err != nil {
		t.Fatalf("PrepareClientCreate with cap 0: %v", err)
	}
}

// "Active" means enabled in at least one inbound. An account switched off
// everywhere, and one no inbound serves at all, hold ledger rows but no live
// customer, so neither counts against the cap.
func TestMaxClientsDisabledAccountsDoNotCount(t *testing.T) {
	reseller := seedCapsReseller(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, MaxClients: 1,
	})
	inbound := seedCapsInbound(t, 42004, capClient{"off", false})
	ownCapsAccount(t, reseller.Id, inbound.Id, "off")
	ownCapsAccount(t, reseller.Id, inbound.Id, "unserved") // no entry anywhere

	rs := &ResellerService{}
	if n, err := rs.ActiveClientCount(reseller.Id); err != nil || n != 0 {
		t.Fatalf("ActiveClientCount = %d, %v; want 0", n, err)
	}
	if _, err := rs.PrepareClientCreate(reseller, capsCreateBody("new")); err != nil {
		t.Fatalf("create with only disabled accounts against a cap of 1: %v", err)
	}
}

// --- 1.2 MaxCreateGB ------------------------------------------------------------

// The ceiling mirrors the floor: MinCreateGB is checked on the create's total
// and on nothing else, so MaxCreateGB is checked on the create's total and on
// the total a top-up would RESULT in. A deduct is never refused by it: an
// account already over a cap an admin just lowered has to stay shrinkable.
func TestQuoteMaxCreateGB(t *testing.T) {
	capped := model.ResellerProfile{AllowanceBytes: 1000 * gb, MaxCreateGB: 10}
	runQuoteCases(t, []quoteCase{
		{
			name:    "a create one byte over the cap is refused",
			in:      QuoteInput{Profile: capped, Create: true, NewTotal: 10*gb + 1},
			wantErr: ErrAboveMaxCreate,
		},
		{
			name:        "a create exactly at the cap is allowed",
			in:          QuoteInput{Profile: capped, Create: true, NewTotal: 10 * gb},
			wantDelta:   10 * gb,
			wantCharged: 10 * gb,
		},
		{
			name:    "a top-up that lands past the cap is refused",
			in:      QuoteInput{Profile: capped, OldTotal: 8 * gb, NewTotal: 11 * gb, OldCharged: 8 * gb},
			wantErr: ErrAboveMaxCreate,
		},
		{
			name:        "a top-up that lands exactly on the cap is allowed",
			in:          QuoteInput{Profile: capped, OldTotal: 8 * gb, NewTotal: 10 * gb, OldCharged: 8 * gb},
			wantDelta:   2 * gb,
			wantCharged: 10 * gb,
		},
		{
			// The cap judges the resulting total, not the step: a small top-up
			// of an already-large account is still a bigger account.
			name:    "a small top-up of an at-cap account is refused",
			in:      QuoteInput{Profile: capped, OldTotal: 10 * gb, NewTotal: 10*gb + 1, OldCharged: 10 * gb},
			wantErr: ErrAboveMaxCreate,
		},
		{
			name:        "a deduct from above the cap is still allowed",
			in:          QuoteInput{Profile: capped, OldTotal: 20 * gb, NewTotal: 15 * gb, OldCharged: 20 * gb},
			wantDelta:   -5 * gb,
			wantCharged: 15 * gb,
		},
		{
			name:        "cap zero is no cap",
			in:          QuoteInput{Profile: unlimitedReseller(), Create: true, NewTotal: 500 * gb},
			wantDelta:   500 * gb,
			wantCharged: 500 * gb,
		},
	})
}

// Floor and ceiling together form one range, and the floor's behaviour is
// unchanged by the ceiling existing.
func TestQuoteMinAndMaxCreateGBFormOneRange(t *testing.T) {
	ranged := model.ResellerProfile{AllowanceBytes: 1000 * gb, MinCreateGB: 5, MaxCreateGB: 10}
	runQuoteCases(t, []quoteCase{
		{
			name:    "below the floor is still refused as a floor violation",
			in:      QuoteInput{Profile: ranged, Create: true, NewTotal: 4 * gb},
			wantErr: ErrBelowMinCreate,
		},
		{
			name:        "inside the range is allowed",
			in:          QuoteInput{Profile: ranged, Create: true, NewTotal: 7 * gb},
			wantDelta:   7 * gb,
			wantCharged: 7 * gb,
		},
		{
			name:    "above the ceiling is refused as a ceiling violation",
			in:      QuoteInput{Profile: ranged, Create: true, NewTotal: 11 * gb},
			wantErr: ErrAboveMaxCreate,
		},
	})
}

// --- 1.3 reseller expiry ---------------------------------------------------------

func TestIsExpired(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	for _, tc := range []struct {
		name     string
		expireAt int64
		want     bool
	}{
		{"zero never expires", 0, false},
		{"a deadline in the future has not expired", now.Unix() + 3600, false},
		{"a deadline in the past has expired", now.Unix() - 1, true},
		{"the deadline itself counts as expired", now.Unix(), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsExpired(model.ResellerProfile{ExpireAt: tc.expireAt}, now); got != tc.want {
				t.Errorf("IsExpired(ExpireAt=%d) = %v; want %v", tc.expireAt, got, tc.want)
			}
		})
	}
}

// An expired reseller's create is refused before any charge, exactly like the
// account cap: no spent bytes, no ownership row.
func TestExpiredResellerCannotCreate(t *testing.T) {
	reseller := seedCapsReseller(t, model.ResellerProfile{
		AllowanceBytes: 100 * gb, ExpireAt: time.Now().Add(-time.Hour).Unix(),
	})

	rs := &ResellerService{}
	if _, err := rs.PrepareClientCreate(reseller, capsCreateBody("new")); !errors.Is(err, ErrResellerExpired) {
		t.Fatalf("err = %v; want ErrResellerExpired", err)
	}
	if spent := capsSpent(t, reseller.Id); spent != 0 {
		t.Errorf("SpentBytes = %d; a refused create must not charge", spent)
	}
	var rows int64
	database.GetDB().Model(&model.ResellerClient{}).Where("email = ?", "new").Count(&rows)
	if rows != 0 {
		t.Error("an ownership row was written for the refused create")
	}
}

// A reseller whose deadline is still ahead of them creates as usual, and so
// does one with no deadline at all.
func TestUnexpiredResellerCanCreate(t *testing.T) {
	for _, tc := range []struct {
		name     string
		expireAt int64
	}{
		{"deadline a day away", time.Now().Add(24 * time.Hour).Unix()},
		{"no deadline", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reseller := seedCapsReseller(t, model.ResellerProfile{
				AllowanceBytes: 100 * gb, ExpireAt: tc.expireAt,
			})
			rs := &ResellerService{}
			ticket, err := rs.PrepareClientCreate(reseller, capsCreateBody("new"))
			if err != nil {
				t.Fatalf("PrepareClientCreate: %v", err)
			}
			if !ticket.Active {
				t.Error("the create must reserve as usual")
			}
		})
	}
}

// --- 2.8 delete credit ----------------------------------------------------------

// The delete credit turns on one number: the same monotonic AllTime-based
// consumed figure RefundDeleted always settles on. At or under the credit the
// FULL charge comes back; one byte over it, the ordinary rule (refund =
// charged − consumed, consumed stays burned) applies unchanged. Credit 0 is
// the pre-feature behaviour in both directions: an untouched account already
// refunded in full (charged − 0), a used one refunds only its unused part.
func TestRefundDeletedDeleteCreditBoundary(t *testing.T) {
	for _, tc := range []struct {
		name     string
		credit   int64
		consumed int64
		charged  int64
		wantSpent int64
	}{
		{"below the credit refunds the full charge", 5 * gb, 4 * gb, 10 * gb, 30 * gb},
		{"consumed exactly at the credit refunds the full charge", 5 * gb, 5 * gb, 10 * gb, 30 * gb},
		{"one byte above the credit refunds only the unused part", 5 * gb, 5*gb + 1, 10 * gb, 35*gb + 1},
		{"credit zero keeps the old rule for a used account", 0, 4 * gb, 10 * gb, 34 * gb},
		{"credit zero keeps the old full refund for an untouched account", 0, 0, 10 * gb, 30 * gb},
		{"a credit above the charge still refunds only the charge", 15 * gb, 12 * gb, 10 * gb, 30 * gb},
		{"consumption counts from the charge base, not the whole life", 5 * gb, 3 * gb, 10 * gb, 30 * gb},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reseller := seedCapsReseller(t, model.ResellerProfile{
				AllowanceBytes: 100 * gb, SpentBytes: 40 * gb, DeleteCreditBytes: tc.credit,
			})
			base := int64(0)
			if tc.name == "consumption counts from the charge base, not the whole life" {
				base = 100 * gb // allTime = base + consumed
			}
			if err := database.GetDB().Create(&model.ResellerClient{
				Email: "sold", InboundId: 1, UserId: reseller.Id,
				ChargedBytes: tc.charged, AllTimeBase: base,
			}).Error; err != nil {
				t.Fatalf("create ledger row: %v", err)
			}
			rs := &ResellerService{}
			if err := rs.RefundDeleted("sold", base+tc.consumed, true); err != nil {
				t.Fatalf("RefundDeleted: %v", err)
			}
			if got := capsSpent(t, reseller.Id); got != tc.wantSpent {
				t.Errorf("SpentBytes = %d; want %d (refund %d)", got, tc.wantSpent, 40*gb-got)
			}
			var rows int64
			database.GetDB().Model(&model.ResellerClient{}).Where("email = ?", "sold").Count(&rows)
			if rows != 0 {
				t.Error("the ledger row survived the delete")
			}
		})
	}
}

// --- 2.6 speed / IP caps ----------------------------------------------------------

// capsCreateBodyWith is capsCreateBody plus extra posted client fields
// (speed overrides, limitIp, templateId), in the shapes the client form
// really posts them: numbers, or JSON null for an unset speed override.
func capsCreateBodyWith(email string, extra map[string]any) *model.Inbound {
	client := map[string]any{"email": email, "totalGB": float64(gb), "enable": true}
	for k, v := range extra {
		client[k] = v
	}
	raw, err := json.Marshal(map[string]any{"clients": []any{client}})
	if err != nil {
		panic(err)
	}
	return &model.Inbound{Id: 1, Settings: string(raw)}
}

func cappedSpeedProfile() model.ResellerProfile {
	return model.ResellerProfile{AllowanceBytes: 100 * gb, MaxSpeedKBs: 1000, MaxIPCount: 3}
}

// The ceilings bind a create BEFORE pricing: every refusal below must leave
// the balance unspent and write no ownership row.
func TestSpeedAndIPCapsBlockCreate(t *testing.T) {
	for _, tc := range []struct {
		name    string
		extra   map[string]any
		wantErr error
	}{
		{"download one KB/s over the cap", map[string]any{"speedLimitDown": float64(1001), "limitIp": float64(2)}, ErrSpeedOverCap},
		{"upload one KB/s over the cap", map[string]any{"speedLimitUp": float64(1001), "limitIp": float64(2)}, ErrSpeedOverCap},
		{"an explicit unlimited speed override exceeds the cap", map[string]any{"speedLimitDown": float64(0), "limitIp": float64(2)}, ErrSpeedOverCap},
		{"an IP count over the cap", map[string]any{"speedLimitDown": float64(500), "limitIp": float64(4)}, ErrIPOverCap},
		{"an unlimited IP count exceeds the cap", map[string]any{"speedLimitDown": float64(500), "limitIp": float64(0)}, ErrIPOverCap},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reseller := seedCapsReseller(t, cappedSpeedProfile())
			rs := &ResellerService{}
			if _, err := rs.PrepareClientCreate(reseller, capsCreateBodyWith("new", tc.extra)); !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v; want %v", err, tc.wantErr)
			}
			if spent := capsSpent(t, reseller.Id); spent != 0 {
				t.Errorf("SpentBytes = %d; a refused create must not charge", spent)
			}
			var rows int64
			database.GetDB().Model(&model.ResellerClient{}).Where("email = ?", "new").Count(&rows)
			if rows != 0 {
				t.Error("an ownership row was written for the refused create")
			}
		})
	}
}

// At the cap is allowed, in both directions and for the IP count at once; an
// unset (null) speed override inherits the inbound's admin-set rate and is
// not the reseller's to be judged on.
func TestSpeedAndIPCapsAllowAtCapAndInherit(t *testing.T) {
	for _, tc := range []struct {
		name  string
		extra map[string]any
	}{
		{"exactly at both caps", map[string]any{"speedLimitDown": float64(1000), "speedLimitUp": float64(1000), "limitIp": float64(3)}},
		{"speed inherited (null), IP under the cap", map[string]any{"speedLimitDown": nil, "speedLimitUp": nil, "limitIp": float64(1)}},
		{"speed keys absent entirely, IP at the cap", map[string]any{"limitIp": float64(3)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reseller := seedCapsReseller(t, cappedSpeedProfile())
			rs := &ResellerService{}
			ticket, err := rs.PrepareClientCreate(reseller, capsCreateBodyWith("new", tc.extra))
			if err != nil {
				t.Fatalf("PrepareClientCreate: %v", err)
			}
			if !ticket.Active {
				t.Error("the create at the cap must reserve as usual")
			}
		})
	}
}

// Cap 0 on both fields is the pre-feature behaviour: any speed (including an
// explicit unlimited override) and any IP count go through.
func TestSpeedAndIPCapsZeroMeansNoCeiling(t *testing.T) {
	reseller := seedCapsReseller(t, model.ResellerProfile{AllowanceBytes: 100 * gb})
	rs := &ResellerService{}
	if _, err := rs.PrepareClientCreate(reseller, capsCreateBodyWith("new",
		map[string]any{"speedLimitDown": float64(0), "speedLimitUp": float64(999999), "limitIp": float64(0)})); err != nil {
		t.Fatalf("PrepareClientCreate with caps 0: %v", err)
	}
}

// The ceilings bind an edit the same way, before pricing: a refused edit
// moves no money and leaves the charge where it was.
func TestSpeedAndIPCapsBlockUpdate(t *testing.T) {
	profile := cappedSpeedProfile()
	profile.SpentBytes = 5 * gb
	for _, tc := range []struct {
		name    string
		extra   string
		wantErr error
	}{
		{"speed over the cap", `"speedLimitDown":2000,"limitIp":2`, ErrSpeedOverCap},
		{"IP count over the cap", `"speedLimitDown":500,"limitIp":9`, ErrIPOverCap},
		{"unlimited IP count", `"speedLimitDown":500,"limitIp":0`, ErrIPOverCap},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMembershipFixture(t, profile, 5*gb)
			data := &model.Inbound{
				Id:       f.away.Id,
				Protocol: model.VMESS,
				Settings: `{"clients":[{"id":"uuid-sold-one","email":"sold-one","enable":true,"totalGB":5368709120,` + tc.extra + `}]}`,
			}
			if _, err := f.rs.PrepareClientUpdate(f.reseller, data, "uuid-sold-one"); !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v; want %v", err, tc.wantErr)
			}
			if got := f.spent(t); got != 5*gb {
				t.Errorf("SpentBytes = %d; a refused edit must not move money", got)
			}
			if rc := f.ledgerRow(t); rc == nil || rc.ChargedBytes != 5*gb {
				t.Errorf("ledger row = %+v; want the charge unmoved at %d", rc, 5*gb)
			}
		})
	}

	t.Run("at the cap the edit runs", func(t *testing.T) {
		f := newMembershipFixture(t, profile, 5*gb)
		data := &model.Inbound{
			Id:       f.away.Id,
			Protocol: model.VMESS,
			Settings: `{"clients":[{"id":"uuid-sold-one","email":"sold-one","enable":true,"totalGB":5368709120,"speedLimitDown":1000,"speedLimitUp":1000,"limitIp":3}]}`,
		}
		if _, err := f.rs.PrepareClientUpdate(f.reseller, data, "uuid-sold-one"); err != nil {
			t.Fatalf("PrepareClientUpdate at the cap: %v", err)
		}
	})
}

// A template carries no speed/IP of its own, but a template-based create
// posts the client's fields beside the templateId — and those are refused
// over the caps, never silently clamped to them.
func TestSpeedAndIPCapsApplyToTemplateCreates(t *testing.T) {
	seedTemplate := func(t *testing.T, reseller *model.User) *model.AccountTemplate {
		t.Helper()
		tpl := &model.AccountTemplate{Name: "capped-template", TotalGB: gb, InboundIds: "[1]"}
		if err := database.GetDB().Create(tpl).Error; err != nil {
			t.Fatalf("create template: %v", err)
		}
		if err := database.GetDB().Create(&model.ResellerTemplate{
			ResellerUserId: reseller.Id, TemplateId: tpl.Id,
		}).Error; err != nil {
			t.Fatalf("assign template: %v", err)
		}
		return tpl
	}

	reseller := seedCapsReseller(t, cappedSpeedProfile())
	tpl := seedTemplate(t, reseller)
	rs := &ResellerService{}
	if _, err := rs.PrepareClientCreate(reseller, capsCreateBodyWith("new",
		map[string]any{"templateId": float64(tpl.Id), "speedLimitDown": float64(2000), "limitIp": float64(2)})); !errors.Is(err, ErrSpeedOverCap) {
		t.Fatalf("err = %v; want ErrSpeedOverCap for a template create over the cap", err)
	}
	if spent := capsSpent(t, reseller.Id); spent != 0 {
		t.Errorf("SpentBytes = %d; a refused template create must not charge", spent)
	}

	reseller2 := seedCapsReseller(t, cappedSpeedProfile())
	tpl2 := seedTemplate(t, reseller2)
	if _, err := rs.PrepareClientCreate(reseller2, capsCreateBodyWith("new",
		map[string]any{"templateId": float64(tpl2.Id), "speedLimitDown": float64(500), "limitIp": float64(2)})); err != nil {
		t.Fatalf("template create under the caps: %v", err)
	}
}

// The house path is not a reseller at all: Prepare* return an inactive
// ticket before any cap is read, so an admin's values are never judged
// against a profile they do not have.
func TestSpeedAndIPCapsDoNotBindAdmins(t *testing.T) {
	newInboundDB(t)
	admin := &model.User{Username: "house-admin", Password: "x", Enable: true}
	rs := &ResellerService{}
	ticket, err := rs.PrepareClientCreate(admin, capsCreateBodyWith("new",
		map[string]any{"speedLimitDown": float64(999999), "limitIp": float64(0)}))
	if err != nil {
		t.Fatalf("admin PrepareClientCreate: %v", err)
	}
	if ticket.Active {
		t.Error("an admin's create must stay an inactive ticket")
	}
	ticket, err = rs.PrepareClientUpdate(admin, capsCreateBodyWith("new",
		map[string]any{"speedLimitDown": float64(999999), "limitIp": float64(0)}), "uuid-new")
	if err != nil {
		t.Fatalf("admin PrepareClientUpdate: %v", err)
	}
	if ticket.Active {
		t.Error("an admin's update must stay an inactive ticket")
	}
}

// Enabled on ONE of several inbounds is active, and counts once however many
// inbounds serve the account.
func TestActiveClientCountEnabledOnOneInboundCountsOnce(t *testing.T) {
	reseller := seedCapsReseller(t, model.ResellerProfile{AllowanceBytes: 100 * gb})
	a := seedCapsInbound(t, 42005, capClient{"multi", false}, capClient{"only-a", true})
	b := seedCapsInbound(t, 42006, capClient{"multi", true})
	ownCapsAccount(t, reseller.Id, a.Id, "multi")
	ownCapsAccount(t, reseller.Id, a.Id, "only-a")
	_ = b

	rs := &ResellerService{}
	if n, err := rs.ActiveClientCount(reseller.Id); err != nil || n != 2 {
		t.Fatalf("ActiveClientCount = %d, %v; want 2 (multi counts once, via inbound B)", n, err)
	}
}
