package sub

import (
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// Host templates (inbound phase 1.2): token expansion, custom variables,
// the "*" salt, and the Jalali conversion.

func TestJalaliKnownPairs(t *testing.T) {
	cases := []struct{ gy, gm, gd, jy, jm, jd int }{
		{2024, 3, 20, 1403, 1, 1},   // Nowruz 1403
		{2025, 3, 21, 1404, 1, 1},   // Nowruz 1404
		{2023, 9, 23, 1402, 7, 1},   // 1 Mehr 1402
		{2000, 1, 1, 1378, 10, 11},  // Y2K
		{1979, 2, 11, 1357, 11, 22}, // 22 Bahman 1357
		{2024, 2, 29, 1402, 12, 10}, // leap day
		{2025, 11, 28, 1404, 9, 7},
	}
	for _, c := range cases {
		jy, jm, jd := gregorianToJalali(c.gy, c.gm, c.gd)
		if jy != c.jy || jm != c.jm || jd != c.jd {
			t.Errorf("gregorianToJalali(%d-%02d-%02d) = %d/%02d/%02d, want %d/%02d/%02d",
				c.gy, c.gm, c.gd, jy, jm, jd, c.jy, c.jm, c.jd)
		}
	}
}

func templateTestService() *SubService {
	s := &SubService{address: "panel.example", remarkModel: "-ieo"}
	s.hostVars = map[string]string{"BRAND": "Acme", "SUPPORT": "@acme"}
	return s
}

func templateTestInbound() *model.Inbound {
	return &model.Inbound{
		Remark:         "IB",
		Protocol:       model.VLESS,
		StreamSettings: `{"network":"ws","security":"tls"}`,
	}
}

// Every built-in token expands, from the inbound's preloaded traffic row
// (the unmigrated path resolveTraffic falls back to).
func TestHostTemplateExpansionAllTokens(t *testing.T) {
	s := templateTestService()
	ib := templateTestInbound()
	exp := time.Date(2027, 11, 28, 12, 0, 0, 0, time.Local)
	ib.ClientStats = []xray.ClientTraffic{{
		Email: "u@test", Enable: true,
		Up: 512, Down: 512, Total: 2048,
		ExpiryTime: exp.UnixMilli(),
	}}
	ctx := s.hostTemplateContext(ib, "u@test")
	got := expandHostTemplate(
		"{USERNAME}|{DATA_USAGE}|{DATA_LIMIT}|{DATA_LEFT}|{USAGE_PERCENTAGE}|{EXPIRE_DATE}|{JALALI_EXPIRE_DATE}|{STATUS}|{STATUS_EMOJI}|{PROTOCOL}|{TRANSPORT}|{BRAND}|{DAYS_LEFT}",
		ctx, "")
	for _, want := range []string{"u@test", "1.00KB", "2.00KB", "50.00", "2027-11-28", "1406/09/07", "Active", "✅", "vless", "ws", "Acme"} {
		if !strings.Contains(got, want) {
			t.Errorf("expansion %q missing %q", got, want)
		}
	}
	if strings.Contains(got, "{") {
		t.Errorf("expansion left a token behind: %q", got)
	}
}

// Unknown tokens are left exactly as written (PasarGuard behaviour),
// and unlimited / no-expiry accounts render "∞".
func TestHostTemplateUnknownTokenAndUnlimited(t *testing.T) {
	s := templateTestService()
	ib := templateTestInbound()
	ctx := s.hostTemplateContext(ib, "ghost@test")
	got := expandHostTemplate("{NOPE} {DATA_LIMIT} {DAYS_LEFT} {EXPIRE_DATE}", ctx, "")
	if got != "{NOPE} ∞ ∞ ∞" {
		t.Fatalf("got %q", got)
	}
}

// Status mapping: disabled, expired, limited.
func TestHostTemplateStatuses(t *testing.T) {
	s := templateTestService()
	mk := func(mut func(*xray.ClientTraffic)) string {
		ib := templateTestInbound()
		ct := xray.ClientTraffic{Email: "u@test", Enable: true, Total: 100, ExpiryTime: time.Now().Add(72 * time.Hour).UnixMilli()}
		mut(&ct)
		ib.ClientStats = []xray.ClientTraffic{ct}
		return s.hostTemplateContext(ib, "u@test")["STATUS"]
	}
	if got := mk(func(c *xray.ClientTraffic) { c.Enable = false }); got != "Disabled" {
		t.Errorf("disabled: got %q", got)
	}
	if got := mk(func(c *xray.ClientTraffic) { c.ExpiryTime = time.Now().Add(-time.Hour).UnixMilli() }); got != "Expired" {
		t.Errorf("expired: got %q", got)
	}
	if got := mk(func(c *xray.ClientTraffic) { c.Up = 100 }); got != "Limited" {
		t.Errorf("limited: got %q", got)
	}
}

func TestParseHostCustomVars(t *testing.T) {
	vars := parseHostCustomVars("# comment\n brand = Acme \nEMPTY=\nnoequals\nX=1=2\n")
	if vars["BRAND"] != "Acme" || vars["X"] != "1=2" {
		t.Fatalf("vars=%v", vars)
	}
	if _, ok := vars["NOEQUALS"]; ok {
		t.Fatalf("line without = must be skipped: %v", vars)
	}
	if v, ok := vars["EMPTY"]; !ok || v != "" {
		t.Fatalf("empty value must be kept: %v", vars)
	}
}

// Salt: stable for one client across calls, different between clients,
// and persisted into the inbound's client entry in the DB.
func TestHostSaltStabilityAndPersistence(t *testing.T) {
	ib := hostTestInbound(t, hostTestStream)
	s := hostTestService()
	// A second client on the same inbound.
	ib2 := *ib
	_ = ib2

	salt1 := s.hostSalt(ib, hostTestEmail)
	if salt1 == "" || strings.ContainsAny(salt1, "*{} ") {
		t.Fatalf("bad salt %q", salt1)
	}
	// Fresh service (new "request"): the salt must come back from storage.
	s2 := hostTestService()
	if got := s2.hostSalt(ib, hostTestEmail); got != salt1 {
		t.Fatalf("salt not stable: %q vs %q", got, salt1)
	}
	// Persisted on the client entry in the DB row.
	var stored model.Inbound
	if err := database.GetDB().First(&stored, ib.Id).Error; err != nil {
		t.Fatal(err)
	}
	clients, err := s.inboundService.GetClients(&stored)
	if err != nil || len(clients) != 1 || clients[0].HostSalt != salt1 {
		t.Fatalf("persisted salt: clients=%v err=%v", clients, err)
	}
	// A different client gets a different salt.
	other := s.hostSalt(ib, "other@test")
	if other == salt1 {
		t.Fatalf("two clients share a salt %q", salt1)
	}
}

// "*" in a host address expands to the salt; the same client keeps the
// same expanded address across requests.
func TestHostAddressWildcardSalt(t *testing.T) {
	ib := hostTestInbound(t, hostTestStream)
	addHost(t, &model.InboundHost{InboundId: ib.Id, Remark: "H", Address: "*.cdn.example", Enable: true})
	h := hostTestService().enabledHosts(ib.Id)[0]
	a1 := hostTestService().hostAddress(h, ib, hostTestEmail)
	a2 := hostTestService().hostAddress(h, ib, hostTestEmail)
	if a1 != a2 {
		t.Fatalf("wildcard address not stable: %q vs %q", a1, a2)
	}
	if strings.Contains(a1, "*") || !strings.HasSuffix(a1, ".cdn.example") {
		t.Fatalf("wildcard not expanded: %q", a1)
	}
	// Remark templates expand through hostRemark too.
	h.Remark = "{USERNAME} *"
	r := hostTestService().hostRemark(ib, hostTestEmail, h)
	if !strings.HasPrefix(r, hostTestEmail+" ") || strings.Contains(r, "*") {
		t.Fatalf("remark expansion: %q", r)
	}
}

// A plain host (no tokens, no "*") renders byte-identically to 1.1.
func TestHostTemplatePlainUnchanged(t *testing.T) {
	ib := hostTestInbound(t, hostTestStream)
	addHost(t, &model.InboundHost{InboundId: ib.Id, Remark: "Plain", Address: "cdn.example", Enable: true})
	s := hostTestService()
	h := s.enabledHosts(ib.Id)[0]
	if got := s.hostAddress(h, ib, hostTestEmail); got != "cdn.example" {
		t.Fatalf("plain address changed: %q", got)
	}
	if got := s.hostRemark(ib, hostTestEmail, h); got != "Plain" {
		t.Fatalf("plain remark changed: %q", got)
	}
}
