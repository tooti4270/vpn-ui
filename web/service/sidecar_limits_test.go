package service

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// The cap resolution must be the core sidecar's own rules restated:
// the inbound default applies to everyone, a client's own LimitIP
// overrides it, 0 from both is uncapped (absent), and the strategy is
// the inbound's with anything but "accept" reading as reject.
func TestSidecarIPCaps(t *testing.T) {
	ib := &model.Inbound{IPLimit: 2, IPLimitStrategy: "accept"}
	clients := []model.Client{
		{Email: "inherit@test"},                 // inbound default 2
		{Email: "own@test", LimitIP: 1},         // own cap wins
		{Email: "free@test", LimitIP: 0},        // still inherits (0 is not an override)
		{Email: ""},                             // no identity: skipped
	}
	caps := sidecarIPCaps(ib, clients)
	if len(caps) != 3 {
		t.Fatalf("caps = %v, want 3 entries", caps)
	}
	if caps["inherit@test"] != (sidecarIPCap{Limit: 2, Strategy: "accept"}) {
		t.Errorf("inherit = %v", caps["inherit@test"])
	}
	if caps["own@test"].Limit != 1 {
		t.Errorf("own = %v, want limit 1", caps["own@test"])
	}
	if caps["free@test"].Limit != 2 {
		t.Errorf("free = %v, want inherited 2", caps["free@test"])
	}

	uncapped := sidecarIPCaps(&model.Inbound{}, []model.Client{{Email: "a@test"}})
	if len(uncapped) != 0 {
		t.Errorf("no caps anywhere = %v, want empty", uncapped)
	}
	typo := sidecarIPCaps(&model.Inbound{IPLimit: 1, IPLimitStrategy: "accep"}, []model.Client{{Email: "a@test"}})
	if typo["a@test"].Strategy != "reject" {
		t.Errorf("typo strategy = %q, want reject (the safe default)", typo["a@test"].Strategy)
	}
}

func cutIDs(cuts []clashConnection) map[string]bool {
	out := map[string]bool{}
	for _, c := range cuts {
		out[c.ID] = true
	}
	return out
}

// Reject keeps the earliest addresses and cuts the newcomers; accept
// keeps the newest and cuts the established. Loopback, account-less
// and unknown-tag connections are never cut but non-loopback ones are
// still observed for telemetry.
func TestPlanIPLimitCuts(t *testing.T) {
	base := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	at := func(sec int) time.Time { return base.Add(time.Duration(sec) * time.Second) }
	conns := []clashConnection{
		{ID: "a1", Tag: "sb-in", User: "u@test", SourceIP: "203.0.113.1", Start: at(0)},
		{ID: "a2", Tag: "sb-in", User: "u@test", SourceIP: "203.0.113.1", Start: at(30)}, // same IP, second conn
		{ID: "b1", Tag: "sb-in", User: "u@test", SourceIP: "203.0.113.2", Start: at(60)},
		{ID: "c1", Tag: "sb-in", User: "u@test", SourceIP: "203.0.113.3", Start: at(120)},
		{ID: "l1", Tag: "sb-in", User: "u@test", SourceIP: "127.0.0.1", Start: at(180)},   // panel probe: never counts
		{ID: "n1", Tag: "sb-in", User: "", SourceIP: "203.0.113.9", Start: at(200)},       // no attribution: never cut
		{ID: "x1", Tag: "other-in", User: "u@test", SourceIP: "203.0.113.10", Start: at(210)}, // unknown tag
		{ID: "d1", Tag: "sb-in", User: "v@test", SourceIP: "198.51.100.7", Start: at(240)},    // uncapped user
	}
	caps := map[string]map[string]sidecarIPCap{
		"sb-in": {"u@test": {Limit: 2, Strategy: "reject"}},
	}
	cuts, observed := planIPLimitCuts(conns, caps)
	ids := cutIDs(cuts)
	if len(cuts) != 1 || !ids["c1"] {
		t.Errorf("reject cuts = %v, want only c1 (the third distinct address)", ids)
	}
	// Observed addresses are sorted as strings (deterministic output),
	// so .10 precedes .2.
	wantObs := []string{"203.0.113.1", "203.0.113.10", "203.0.113.2", "203.0.113.3"}
	if fmt.Sprint(observed["u@test"]) != fmt.Sprint(wantObs) {
		t.Errorf("observed[u] = %v, want %v (loopback excluded, unknown tag still observed)", observed["u@test"], wantObs)
	}
	if fmt.Sprint(observed["v@test"]) != "[198.51.100.7]" {
		t.Errorf("observed[v] = %v", observed["v@test"])
	}

	caps["sb-in"]["u@test"] = sidecarIPCap{Limit: 2, Strategy: "accept"}
	cuts, _ = planIPLimitCuts(conns, caps)
	ids = cutIDs(cuts)
	if len(cuts) != 2 || !ids["a1"] || !ids["a2"] {
		t.Errorf("accept cuts = %v, want a1+a2 (the established address's connections)", ids)
	}

	caps["sb-in"]["u@test"] = sidecarIPCap{Limit: 3, Strategy: "reject"}
	cuts, _ = planIPLimitCuts(conns, caps)
	if len(cuts) != 0 {
		t.Errorf("at-cap cuts = %v, want none", cutIDs(cuts))
	}
}

// Connection-tag aliases: a shadowtls account's live connections are
// tracked under the detour shadowsocks tag (<tag>-ss), live-verified,
// so the caps must be registered there too; other families are direct.
func TestSidecarConnTags(t *testing.T) {
	st := &model.Inbound{Tag: "inbound-8455", Protocol: model.ShadowTLS}
	if got := sidecarConnTags(st); len(got) != 2 || got[0] != "inbound-8455" || got[1] != "inbound-8455-ss" {
		t.Errorf("shadowtls tags = %v", got)
	}
	snell := &model.Inbound{Tag: "inbound-8456", Protocol: model.Snell}
	if got := sidecarConnTags(snell); len(got) != 1 || got[0] != "inbound-8456" {
		t.Errorf("snell tags = %v", got)
	}
	// A cut planned through the detour tag: the exact live shape.
	base := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	conns := []clashConnection{
		{ID: "s1", Tag: "inbound-8455-ss", User: "u@test", SourceIP: "198.51.100.54", Start: base},
		{ID: "s2", Tag: "inbound-8455-ss", User: "u@test", SourceIP: "10.99.0.1", Start: base.Add(time.Minute)},
	}
	caps := map[string]map[string]sidecarIPCap{
		"inbound-8455":    {"u@test": {Limit: 1, Strategy: "reject"}},
		"inbound-8455-ss": {"u@test": {Limit: 1, Strategy: "reject"}},
	}
	cuts, _ := planIPLimitCuts(conns, caps)
	if len(cuts) != 1 || cuts[0].ID != "s2" {
		t.Errorf("detour-tag cuts = %v, want only s2 (the second source)", cuts)
	}
}

// The Clash client must decode the patched response shape (user
// included) and split metadata.type into its tag.
func TestClashClientAgainstFixture(t *testing.T) {
	var closed []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			closed = append(closed, strings.TrimPrefix(r.URL.Path, "/connections/"))
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_, _ = w.Write([]byte(`{"connections":[{"id":"id-1","metadata":{"network":"tcp","type":"shadowtls/st-1","sourceIP":"203.0.113.5","user":"u@test","destinationIP":"1.1.1.1","sourcePort":"5000","destinationPort":"443","host":"","dnsMode":"normal","processPath":""},"upload":10,"download":20,"start":"2026-11-28T12:00:00Z","chains":["direct"],"rule":"final","rulePayload":""}]}`))
	}))
	defer srv.Close()
	old := clashAPIBase
	clashAPIBase = srv.URL
	defer func() { clashAPIBase = old }()

	conns, err := fetchClashConnections()
	if err != nil {
		t.Fatal(err)
	}
	if len(conns) != 1 {
		t.Fatalf("conns = %v", conns)
	}
	c := conns[0]
	if c.ID != "id-1" || c.Tag != "st-1" || c.User != "u@test" || c.SourceIP != "203.0.113.5" {
		t.Errorf("decoded = %+v", c)
	}
	if err := closeClashConnection("id-1"); err != nil {
		t.Fatal(err)
	}
	if len(closed) != 1 || closed[0] != "id-1" {
		t.Errorf("closed = %v", closed)
	}
}

// The render must carry the loopback Clash controller: without it the
// whole section-2 sing-box enforcement has no surface.
func TestSingboxRenderEnablesClashAPI(t *testing.T) {
	ib := &model.Inbound{
		Id: 7, Tag: "st-1", Protocol: model.ShadowTLS, Enable: true, Port: 8443,
		Settings: `{"handshakeServer":"example.com","handshakePort":443,"handshakePassword":"hs","method":"aes-256-gcm"}`,
	}
	clients := []model.Client{{Email: "u@test", Password: "sspw", ShadowTlsPassword: "stpw"}}
	r, err := RenderSingboxConfig([]*model.Inbound{ib}, map[int][]model.Client{7: clients}, map[string]bool{})
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf(`"external_controller": "127.0.0.1:%d"`, SingboxClashPort)
	if !strings.Contains(string(r.Config), want) {
		t.Errorf("render lacks %s:\n%s", want, r.Config)
	}
	if !strings.Contains(string(r.Config), `"clash_api"`) {
		t.Errorf("render lacks clash_api block:\n%s", r.Config)
	}
}
