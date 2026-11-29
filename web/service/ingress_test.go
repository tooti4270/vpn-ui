package service

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// Ingress (inbound phase 2.2): route CRUD + validation, generated
// fallbacks at render, the decoy handler. The REALITY key below is a
// throwaway test fixture generated for these tests only.

const ingressTestRealityKey = "YB8Scg6n26J23s1YbCoVdiG9CJ96fBgxmmzDkhw3QF8"

func seedIngressInbound(t *testing.T, tag string, port int, proto model.Protocol, nodeId int, stream string) *model.Inbound {
	t.Helper()
	settings := `{"clients":[{"id":"3fa85f64-5717-4562-b3fc-2c963f66afa6","password":"pw-` + tag + `","email":"` + tag + `@example.com","enable":true,"flow":"xtls-rprx-vision"}],"decryption":"none"}`
	if proto == model.Trojan {
		settings = `{"clients":[{"password":"pw-` + tag + `","email":"` + tag + `@example.com","enable":true}]}`
	}
	ib := &model.Inbound{
		UserId: 1, Tag: tag, Port: port, Protocol: proto, Enable: true,
		Settings: settings, StreamSettings: stream, NodeId: nodeId,
		Sniffing: `{"enabled":true,"destOverride":["tls","http"]}`,
	}
	if err := database.GetDB().Create(ib).Error; err != nil {
		t.Fatalf("create inbound %s: %v", tag, err)
	}
	return ib
}

func realityStream() string {
	return `{"network":"tcp","security":"reality","realitySettings":{"show":false,"dest":"www.microsoft.com:443","xver":0,"serverNames":["www.microsoft.com","a.example.com"],"privateKey":"` + ingressTestRealityKey + `","shortIds":["abcd1234"]}}`
}

func TestIngressRouteCRUDAndValidation(t *testing.T) {
	newInboundDB(t)
	var svc IngressService
	entry := seedIngressInbound(t, "inbound-443", 443, model.VLESS, 0, realityStream())
	target := seedIngressInbound(t, "inbound-8443", 8443, model.VLESS, 0, `{"network":"tcp","security":"none"}`)
	nodeTarget := seedIngressInbound(t, "inbound-8444", 8444, model.VLESS, 7, `{"network":"tcp","security":"none"}`)

	// Marking: VLESS ok, Trojan refused.
	trojan := seedIngressInbound(t, "inbound-8445", 8445, model.Trojan, 0, `{"network":"tcp","security":"none"}`)
	if _, err := svc.SetEntry(trojan.Id, true); err == nil {
		t.Error("SetEntry marked a Trojan inbound as an ingress entry")
	}
	marked, err := svc.SetEntry(entry.Id, true)
	if err != nil || !marked.IsIngress {
		t.Fatalf("SetEntry: %v marked=%v", err, marked)
	}

	// Cross-node target rejected (entry local, target on node 7).
	if _, err := svc.AddRoute(&model.IngressRoute{EntryInboundId: entry.Id, MatchType: "sni", Value: "a.example.com", TargetInboundId: nodeTarget.Id, Enable: true}); err == nil {
		t.Error("AddRoute accepted a cross-node target")
	}
	// Self target rejected.
	if _, err := svc.AddRoute(&model.IngressRoute{EntryInboundId: entry.Id, MatchType: "sni", Value: "a.example.com", TargetInboundId: entry.Id, Enable: true}); err == nil {
		t.Error("AddRoute accepted the entry as its own target")
	}
	// Empty value / missing target rejected.
	if _, err := svc.AddRoute(&model.IngressRoute{EntryInboundId: entry.Id, MatchType: "sni", Value: " ", TargetInboundId: target.Id, Enable: true}); err == nil {
		t.Error("AddRoute accepted an empty match value")
	}
	if _, err := svc.AddRoute(&model.IngressRoute{EntryInboundId: entry.Id, MatchType: "sni", Value: "a.example.com", TargetInboundId: 99999, Enable: true}); err == nil {
		t.Error("AddRoute accepted a missing target")
	}

	// Happy path + normalization + ordering.
	r2, err := svc.AddRoute(&model.IngressRoute{EntryInboundId: entry.Id, MatchType: "SNI", Value: " a.example.com ", TargetInboundId: target.Id, SortOrder: 2, Enable: true})
	if err != nil {
		t.Fatalf("AddRoute sni: %v", err)
	}
	if r2.MatchType != "sni" || r2.Value != "a.example.com" {
		t.Errorf("route not normalized: %+v", r2)
	}
	r1, err := svc.AddRoute(&model.IngressRoute{EntryInboundId: entry.Id, MatchType: "alpn", Value: "h2", TargetInboundId: target.Id, SortOrder: 1, Enable: true})
	if err != nil {
		t.Fatalf("AddRoute alpn: %v", err)
	}
	routes, err := svc.GetRoutes(entry.Id)
	if err != nil || len(routes) != 2 {
		t.Fatalf("GetRoutes: %v routes=%d", err, len(routes))
	}
	if routes[0].Id != r1.Id || routes[1].Id != r2.Id {
		t.Errorf("routes not in SortOrder: %d, %d", routes[0].Id, routes[1].Id)
	}

	// Update may not move a route to another entry, and a delete scoped
	// to the wrong entry is a not-found.
	other := seedIngressInbound(t, "inbound-4430", 4430, model.VLESS, 0, realityStream())
	r1.EntryInboundId = other.Id
	if _, err := svc.UpdateRoute(r1); err != nil {
		t.Fatalf("UpdateRoute: %v", err)
	}
	still, err := svc.GetRoute(r1.Id)
	if err != nil || still.EntryInboundId != entry.Id {
		t.Errorf("route moved entries: %+v (%v)", still, err)
	}
	if err := svc.DelRoute(other.Id, r1.Id); err == nil {
		t.Error("DelRoute deleted a route through the wrong entry")
	}
	if err := svc.DelRoute(entry.Id, r1.Id); err != nil {
		t.Fatalf("DelRoute: %v", err)
	}
	routes, _ = svc.GetRoutes(entry.Id)
	if len(routes) != 1 {
		t.Errorf("routes after delete = %d, want 1", len(routes))
	}

	// Unmarking keeps routes but the flag clears.
	if _, err := svc.SetEntry(entry.Id, false); err != nil {
		t.Fatalf("SetEntry off: %v", err)
	}
	reloaded, err := (&InboundService{}).GetInbound(entry.Id)
	if err != nil || reloaded.IsIngress {
		t.Errorf("entry still marked after unmark: %v %+v", err, reloaded)
	}
}

// renderLocal builds the local-scope render the way GetXrayConfig does,
// over every local inbound in the test DB.
func renderLocal(t *testing.T) *xray.Config {
	t.Helper()
	var isvc InboundService
	all, err := isvc.GetAllInbounds()
	if err != nil {
		t.Fatalf("GetAllInbounds: %v", err)
	}
	var locals []*model.Inbound
	for _, ib := range all {
		if ib.NodeId == 0 {
			locals = append(locals, ib)
		}
	}
	cfg := &xray.Config{}
	var xs XrayService
	if err := xs.appendNativeInboundConfigs(cfg, locals, map[string]bool{}); err != nil {
		t.Fatalf("appendNativeInboundConfigs: %v", err)
	}
	return cfg
}

func renderedSettings(t *testing.T, cfg *xray.Config, tag string) map[string]any {
	t.Helper()
	for _, ic := range cfg.InboundConfigs {
		if ic.Tag == tag {
			var m map[string]any
			if err := json.Unmarshal(ic.Settings, &m); err != nil {
				t.Fatalf("unmarshal rendered settings of %s: %v", tag, err)
			}
			return m
		}
	}
	t.Fatalf("inbound %s not rendered; tags: %v", tag, cfg.InboundConfigs)
	return nil
}

func TestIngressRenderGeneratesFallbacksInOrder(t *testing.T) {
	newInboundDB(t)
	var svc IngressService
	entry := seedIngressInbound(t, "inbound-443", 443, model.VLESS, 0, realityStream())
	// The entry ALSO carries hand-edited fallbacks in its stored
	// settings: generated routes must WIN over them.
	stored, err := (&InboundService{}).GetInbound(entry.Id)
	if err != nil {
		t.Fatalf("GetInbound: %v", err)
	}
	var sm map[string]any
	if err := json.Unmarshal([]byte(stored.Settings), &sm); err != nil {
		t.Fatalf("unmarshal stored settings: %v", err)
	}
	sm["fallbacks"] = []any{map[string]any{"name": "hand.example.com", "dest": "127.0.0.1:1", "xver": 0}}
	raw, _ := json.Marshal(sm)
	if err := database.GetDB().Model(model.Inbound{}).Where("id = ?", entry.Id).Update("settings", string(raw)).Error; err != nil {
		t.Fatalf("store hand fallbacks: %v", err)
	}

	target := seedIngressInbound(t, "inbound-8443", 8443, model.VLESS, 0, `{"network":"tcp","security":"none"}`)
	target2 := seedIngressInbound(t, "inbound-8444", 8444, model.Trojan, 0, `{"network":"tcp","security":"none"}`)
	if _, err := svc.SetEntry(entry.Id, true); err != nil {
		t.Fatalf("SetEntry: %v", err)
	}
	if _, err := svc.AddRoute(&model.IngressRoute{EntryInboundId: entry.Id, MatchType: "sni", Value: "a.example.com", TargetInboundId: target.Id, SortOrder: 2, Enable: true}); err != nil {
		t.Fatalf("AddRoute sni: %v", err)
	}
	if _, err := svc.AddRoute(&model.IngressRoute{EntryInboundId: entry.Id, MatchType: "alpn", Value: "h2", TargetInboundId: target2.Id, SortOrder: 1, Enable: true}); err != nil {
		t.Fatalf("AddRoute alpn: %v", err)
	}
	if _, err := svc.AddRoute(&model.IngressRoute{EntryInboundId: entry.Id, MatchType: "path", Value: "/secret", TargetInboundId: target.Id, SortOrder: 3, Enable: true}); err != nil {
		t.Fatalf("AddRoute path: %v", err)
	}
	// A disabled route must not render.
	if _, err := svc.AddRoute(&model.IngressRoute{EntryInboundId: entry.Id, MatchType: "sni", Value: "off.example.com", TargetInboundId: target.Id, SortOrder: 0, Enable: false}); err != nil {
		t.Fatalf("AddRoute disabled: %v", err)
	}

	cfg := renderLocal(t)
	settings := renderedSettings(t, cfg, "inbound-443")
	fbs, ok := settings["fallbacks"].([]any)
	if !ok || len(fbs) != 4 {
		t.Fatalf("rendered fallbacks = %v, want 4 entries (alpn, sni, path, default)", settings["fallbacks"])
	}
	asMap := func(v any) map[string]any { m, _ := v.(map[string]any); return m }
	if got := asMap(fbs[0]); got["alpn"] != "h2" || got["dest"] != "127.0.0.1:8444" {
		t.Errorf("fallback[0] = %v, want alpn h2 → 127.0.0.1:8444", got)
	}
	if got := asMap(fbs[1]); got["name"] != "a.example.com" || got["dest"] != "127.0.0.1:8443" {
		t.Errorf("fallback[1] = %v, want name a.example.com → 127.0.0.1:8443", got)
	}
	if got := asMap(fbs[2]); got["path"] != "/secret" || got["dest"] != "127.0.0.1:8443" {
		t.Errorf("fallback[2] = %v, want path /secret → 127.0.0.1:8443", got)
	}
	last := asMap(fbs[3])
	if last["dest"] != "127.0.0.1:18099" || len(last) != 2 {
		t.Errorf("default fallback = %v, want only dest 127.0.0.1:18099 + xver", last)
	}
	for _, fb := range fbs {
		if strings.Contains(asMap(fb)["dest"].(string), "hand") || asMap(fb)["name"] == "hand.example.com" || asMap(fb)["name"] == "off.example.com" {
			t.Errorf("hand-written or disabled fallback leaked into render: %v", fb)
		}
	}

	// The generator must not write back into the stored settings.
	reloaded, err := (&InboundService{}).GetInbound(entry.Id)
	if err != nil {
		t.Fatalf("GetInbound after render: %v", err)
	}
	if !strings.Contains(reloaded.Settings, "hand.example.com") || strings.Contains(reloaded.Settings, "a.example.com") {
		t.Errorf("stored settings changed by render: %s", reloaded.Settings)
	}

	// The full rendered config (entry + targets + template-less
	// outbounds) must pass the bundled core's own validation.
	full := map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"inbounds":  cfg.InboundConfigs,
		"outbounds": []any{map[string]any{"protocol": "freedom", "tag": "direct"}},
	}
	rawFull, err := json.Marshal(full)
	if err != nil {
		t.Fatalf("marshal full config: %v", err)
	}
	xrayBin := filepath.Join(os.Getenv("HOME"), "workspace", "tools", "xray", "xray")
	if _, err := os.Stat(xrayBin); err != nil {
		t.Skipf("bundled xray binary not found at %s", xrayBin)
	}
	cfgPath := filepath.Join(t.TempDir(), "ingress.json")
	if err := os.WriteFile(cfgPath, rawFull, 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	out, err := exec.Command(xrayBin, "run", "-test", "-config", cfgPath).CombinedOutput()
	if err != nil {
		t.Fatalf("xray run -test rejected the rendered ingress config: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "Configuration OK") {
		t.Fatalf("xray run -test output: %s", out)
	}
}

func TestIngressNonIngressInboundUnchanged(t *testing.T) {
	newInboundDB(t)
	// An UNMARKED inbound with hand-written fallbacks: the render must
	// keep exactly those — no generated routes, no decoy default.
	plain := seedIngressInbound(t, "inbound-8443", 8443, model.VLESS, 0, `{"network":"tcp","security":"none"}`)
	stored, err := (&InboundService{}).GetInbound(plain.Id)
	if err != nil {
		t.Fatalf("GetInbound: %v", err)
	}
	var sm map[string]any
	if err := json.Unmarshal([]byte(stored.Settings), &sm); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	hand := []any{map[string]any{"name": "keep.example.com", "dest": "127.0.0.1:9999", "xver": float64(1)}}
	sm["fallbacks"] = hand
	raw, _ := json.Marshal(sm)
	if err := database.GetDB().Model(model.Inbound{}).Where("id = ?", plain.Id).Update("settings", string(raw)).Error; err != nil {
		t.Fatalf("store hand fallbacks: %v", err)
	}

	cfg := renderLocal(t)
	settings := renderedSettings(t, cfg, "inbound-8443")
	got, _ := json.Marshal(settings["fallbacks"])
	want, _ := json.Marshal(hand)
	if string(got) != string(want) {
		t.Errorf("non-ingress fallbacks changed by render:\n got %s\nwant %s", got, want)
	}
	if strings.Contains(string(got), "18099") {
		t.Errorf("decoy default leaked into a non-ingress inbound: %s", got)
	}
}

func TestIngressDecoyHandler(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/anything/at/all", nil)
	DecoyHandler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("decoy status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "temporarily unavailable") {
		t.Errorf("decoy page missing its maintenance text: %q", body)
	}
	// The decoy must not fingerprint the panel.
	for _, leak := range []string{"vpn-ui", "3x-ui", "x-ui", "Xray"} {
		if strings.Contains(body, leak) {
			t.Errorf("decoy page leaks %q", leak)
		}
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("decoy content type = %q", ct)
	}
}
