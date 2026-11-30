package service

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// Mieru fixtures (phase 2.10): one mieru inbound with an enabled client, a
// manually disabled one, a panel-depleted one and a passwordless one.
func mieruInbound(transport string) *model.Inbound {
	return &model.Inbound{
		Id: 21, Port: 12012, Protocol: model.Mieru, Enable: true, Tag: "inbound-12012",
		Settings: `{"transport":"` + transport + `","clients":[
			{"email":"alice@example.com","password":"alice-pass","enable":true},
			{"email":"bob@example.com","password":"bob-pass","enable":false},
			{"email":"carol@example.com","password":"carol-pass","enable":true},
			{"email":"dave@example.com","password":"","enable":true}]}`,
	}
}

func mieruClients(t *testing.T, ib *model.Inbound) []model.Client {
	t.Helper()
	clients, err := (&InboundService{}).GetClients(ib)
	if err != nil {
		t.Fatal(err)
	}
	return clients
}

func TestMieruRenderShape(t *testing.T) {
	for _, tc := range []struct {
		transport string
		protocols []string
	}{
		{"tcp", []string{"TCP"}},
		{"udp", []string{"UDP"}},
		{"tcp+udp", []string{"TCP", "UDP"}},
		{"", []string{"TCP"}},
	} {
		ib := mieruInbound(tc.transport)
		data, names, err := RenderMieruConfig(ib, mieruClients(t, ib), map[string]bool{"carol@example.com": false})
		if err != nil {
			t.Fatalf("%s: %v", tc.transport, err)
		}
		// Only alice survives: bob is disabled, carol is panel-depleted,
		// dave has no password.
		if len(names) != 1 || names[0] != "alice@example.com" {
			t.Fatalf("%s: served users = %v, want [alice@example.com]", tc.transport, names)
		}
		var cfg struct {
			PortBindings []struct {
				Port     int    `json:"port"`
				Protocol string `json:"protocol"`
			} `json:"portBindings"`
			Users []struct {
				Name            string `json:"name"`
				Password        string `json:"password"`
				AllowPrivateIP  bool   `json:"allowPrivateIP"`
				AllowLoopbackIP bool   `json:"allowLoopbackIP"`
			} `json:"users"`
		}
		if err := json.Unmarshal(data, &cfg); err != nil {
			t.Fatalf("%s: rendered config does not parse: %v", tc.transport, err)
		}
		if len(cfg.PortBindings) != len(tc.protocols) {
			t.Fatalf("%s: bindings = %v", tc.transport, cfg.PortBindings)
		}
		for i, p := range tc.protocols {
			if cfg.PortBindings[i].Protocol != p || cfg.PortBindings[i].Port != 12012 {
				t.Errorf("%s: binding %d = %v, want port 12012 protocol %s", tc.transport, i, cfg.PortBindings[i], p)
			}
		}
		if len(cfg.Users) != 1 || cfg.Users[0].Name != "alice@example.com" || cfg.Users[0].Password != "alice-pass" {
			t.Errorf("%s: users = %v", tc.transport, cfg.Users)
		}
		// The hardening defaults stay OFF in panel renders.
		if cfg.Users[0].AllowPrivateIP || cfg.Users[0].AllowLoopbackIP {
			t.Errorf("%s: render enabled private/loopback targets", tc.transport)
		}
	}
}

func TestMieruRenderNoUsers(t *testing.T) {
	ib := mieruInbound("tcp")
	data, names, err := RenderMieruConfig(ib, nil, nil)
	if err != nil || data != nil || names != nil {
		t.Errorf("empty render = (%v, %v, %v), want all empty", data, names, err)
	}
}

func TestMieruValidationRejectsNodeTarget(t *testing.T) {
	newInboundDB(t)
	oldNode := seedAuxNode(t, "mieru-old", "1.1.0", "mieru")
	capableNode := seedAuxNode(t, "mieru-ok", "1.2.0", "mieru")
	ib := mieruInbound("tcp")
	if err := validateSidecarInbound(ib, []int{0}); err != nil {
		t.Errorf("local target rejected: %v", err)
	}
	// Since fix section 3 mieru travels: an incapable node is refused
	// by the capability gate, a capable one passes.
	err := validateSidecarInbound(ib, []int{oldNode.Id})
	if err == nil || !strings.Contains(err.Error(), "update the node agent") {
		t.Errorf("old-agent node target error = %v, want the capability refusal", err)
	}
	if err := validateSidecarInbound(ib, []int{capableNode.Id}); err != nil {
		t.Errorf("capable node target rejected: %v", err)
	}
	if err := ValidateProtocolSettings(model.Mieru, `{"transport":"gre"}`); err == nil {
		t.Error("bogus transport accepted")
	}
	if err := ValidateProtocolSettings(model.Mieru, `{"transport":"tcp+udp"}`); err != nil {
		t.Errorf("tcp+udp rejected: %v", err)
	}
}

func TestMieruMetricsParser(t *testing.T) {
	// Shape recorded from mita 3.40.0's GetMetrics JSON (the users object
	// maps each user name to its cumulative counters), wrapped in the
	// log line `mita get metrics` prints it through.
	out := []byte("2026-11-28T09:40:30Z INFO {\"connections\":{\"CurrEstablished\":1},\"users\":{\"alice@example.com\":{\"DownloadBytes\":200000,\"UploadBytes\":5000},\"bob@example.com\":{\"DownloadBytes\":7,\"UploadBytes\":3}}}\n")
	got, err := parseMieruMetrics(out)
	if err != nil {
		t.Fatal(err)
	}
	if got["alice@example.com"] != (mieruUserCounters{Up: 5000, Down: 200000}) {
		t.Errorf("alice = %v", got["alice@example.com"])
	}
	if got["bob@example.com"] != (mieruUserCounters{Up: 3, Down: 7}) {
		t.Errorf("bob = %v", got["bob@example.com"])
	}
	if _, err := parseMieruMetrics([]byte("daemon is not running")); err == nil {
		t.Error("garbage output parsed without error")
	}
}

func TestMieruDeltaFold(t *testing.T) {
	known := map[string]bool{"alice@example.com": true, "bob@example.com": true}
	prev := map[string]mieruUserCounters{"alice@example.com": {Up: 100, Down: 1000}}
	current := map[string]mieruUserCounters{
		"alice@example.com":   {Up: 150, Down: 1300},
		"bob@example.com":     {Up: 40, Down: 90},
		"stranger@example.com": {Up: 999, Down: 999},
	}
	records, state := foldMieruDeltas(21, current, prev, known)
	byEmail := map[string]*xray.ClientTraffic{}
	for _, r := range records {
		byEmail[r.Email] = r
		if r.InboundId != 21 {
			t.Errorf("record for %s stamped inbound %d, want 21", r.Email, r.InboundId)
		}
	}
	if a := byEmail["alice@example.com"]; a == nil || a.Up != 50 || a.Down != 300 {
		t.Errorf("alice delta = %v, want up 50 down 300", a)
	}
	// First sight folds the full cumulative value (panel-managed daemon).
	if b := byEmail["bob@example.com"]; b == nil || b.Up != 40 || b.Down != 90 {
		t.Errorf("bob first-sight delta = %v, want up 40 down 90", b)
	}
	if _, billed := byEmail["stranger@example.com"]; billed {
		t.Error("unknown user billed")
	}
	if _, baselined := state["stranger@example.com"]; baselined {
		t.Error("unknown user baselined")
	}
	// Restart persistence semantics: folding the SAME counters against
	// the persisted state bills nothing (no double count).
	records2, _ := foldMieruDeltas(21, current, state, known)
	if len(records2) != 0 {
		t.Errorf("re-fold after restart billed %v, want nothing", records2)
	}
	// A counter that went backwards (mita's dump wiped) folds as the
	// new value, not a negative.
	back := map[string]mieruUserCounters{"alice@example.com": {Up: 10, Down: 20}}
	records3, _ := foldMieruDeltas(21, back, state, known)
	if len(records3) != 1 || records3[0].Up != 10 || records3[0].Down != 20 {
		t.Errorf("backwards fold = %v, want up 10 down 20", records3)
	}
}

func TestMieruExcludedFromXrayAndSingboxRenders(t *testing.T) {
	ib := mieruInbound("tcp")
	cfg := &xray.Config{}
	xs := &XrayService{}
	if err := xs.appendNativeInboundConfigs(cfg, []*model.Inbound{ib}, map[string]bool{}); err != nil {
		t.Fatal(err)
	}
	blob, _ := json.Marshal(cfg)
	if strings.Contains(string(blob), "mieru") || strings.Contains(string(blob), "12012") {
		t.Errorf("mieru inbound leaked into the Xray render: %s", blob)
	}
	clients := map[int][]model.Client{ib.Id: mieruClients(t, ib)}
	r, err := RenderSingboxConfig([]*model.Inbound{ib}, clients, map[string]bool{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.InboundTags) != 0 || strings.Contains(string(r.Config), "mieru") {
		t.Errorf("mieru inbound leaked into the sing-box render: %s", r.Config)
	}
}
