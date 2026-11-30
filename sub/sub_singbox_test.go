package sub

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Phase 1.5: sing-box subscription format.

func singboxClient() model.Client {
	return model.Client{ID: hostTestUUID, Email: hostTestEmail, Enable: true, SubID: "sub1", Password: "trojanpw", Auth: "hyauth"}
}

func parseSingbox(t *testing.T, raw string) map[string]any {
	t.Helper()
	var cfg map[string]any
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatalf("sing-box output is not JSON: %v\n%s", err, raw)
	}
	return cfg
}

func singboxProxies(t *testing.T, cfg map[string]any) []map[string]any {
	t.Helper()
	obs, _ := cfg["outbounds"].([]any)
	var out []map[string]any
	for _, o := range obs {
		m, _ := o.(map[string]any)
		if m == nil {
			continue
		}
		switch m["type"] {
		case "selector", "urltest", "direct":
			continue
		}
		out = append(out, m)
	}
	return out
}

func TestSingboxVlessReality(t *testing.T) {
	stream := `{"network":"tcp","security":"reality","realitySettings":{"serverName":"www.example.com","serverNames":["www.example.com"],"shortIds":["abcd"],"settings":{"publicKey":"PUBKEY123","fingerprint":"chrome"}}}`
	ib := hostTestInbound(t, stream)
	svc := NewSubSingboxService(hostTestService())
	obs := svc.getOutbounds(ib, singboxClient(), "panel.example")
	if len(obs) != 1 {
		t.Fatalf("want 1 outbound, got %d", len(obs))
	}
	ob := obs[0]
	if ob["type"] != "vless" || ob["uuid"] != hostTestUUID || ob["server"] != "panel.example" || ob["server_port"] != 8443 {
		t.Fatalf("vless outbound wrong: %v", ob)
	}
	tls, _ := ob["tls"].(map[string]any)
	if tls == nil || tls["server_name"] != "www.example.com" {
		t.Fatalf("tls wrong: %v", ob["tls"])
	}
	reality, _ := tls["reality"].(map[string]any)
	if reality == nil || reality["public_key"] != "PUBKEY123" || reality["short_id"] != "abcd" {
		t.Fatalf("reality wrong: %v", tls["reality"])
	}
	if utls, _ := tls["utls"].(map[string]any); utls == nil || utls["fingerprint"] != "chrome" {
		t.Fatalf("utls wrong: %v", tls["utls"])
	}
}

func TestSingboxVmessWsTlsAndHostOverride(t *testing.T) {
	ib := hostTestInbound(t, hostTestStream) // ws + tls, /old, old.example
	// Switch the fixture inbound to VMess.
	if err := database.GetDB().Model(model.Inbound{}).Where("id = ?", ib.Id).Update("protocol", "vmess").Error; err != nil {
		t.Fatal(err)
	}
	ib.Protocol = model.VMESS
	addHost(t, &model.InboundHost{
		InboundId: ib.Id, Remark: "CDN", Address: "cdn.example", Port: 443, SNI: "new.example",
		Enable: true, Kind: "standard",
		ClientSettings: `{"mux":{"enabled":true,"concurrency":7}}`,
	})
	svc := NewSubSingboxService(hostTestService())
	obs := svc.getOutbounds(ib, singboxClient(), "panel.example")
	if len(obs) != 1 {
		t.Fatalf("want 1 outbound, got %d: %v", len(obs), obs)
	}
	ob := obs[0]
	if ob["type"] != "vmess" || ob["server"] != "cdn.example" || ob["server_port"] != 443 {
		t.Fatalf("host override did not land: %v", ob)
	}
	tls, _ := ob["tls"].(map[string]any)
	if tls == nil || tls["server_name"] != "new.example" {
		t.Fatalf("host SNI did not land in tls: %v", ob["tls"])
	}
	tr, _ := ob["transport"].(map[string]any)
	if tr == nil || tr["type"] != "ws" {
		t.Fatalf("ws transport missing: %v", ob["transport"])
	}
	mux, _ := ob["multiplex"].(map[string]any)
	if mux == nil || mux["max_connections"] != 7 {
		t.Fatalf("multiplex from host mux missing: %v", ob["multiplex"])
	}
}

func TestSingboxFullConfigAndRoute(t *testing.T) {
	ib := hostTestInbound(t, hostTestStream)
	_ = ib
	// Drive the whole GetSingbox through the DB fixture: the inbound
	// created by hostTestInbound carries subId "sub1".
	svc := NewSubSingboxService(hostTestService())
	raw, header, err := svc.GetSingbox("sub1", "panel.example")
	if err != nil || raw == "" {
		t.Fatalf("GetSingbox: raw=%q err=%v", raw, err)
	}
	if !strings.Contains(header, "total=") {
		t.Fatalf("header missing usage: %q", header)
	}
	cfg := parseSingbox(t, raw)
	if _, ok := cfg["route"].(map[string]any); !ok {
		t.Fatalf("route block missing: %v", cfg)
	}
	if _, ok := cfg["dns"].(map[string]any); !ok {
		t.Fatalf("dns block missing")
	}
	proxies := singboxProxies(t, cfg)
	if len(proxies) != 1 || proxies[0]["type"] != "vless" {
		t.Fatalf("proxies wrong: %v", proxies)
	}
}

func TestSingboxRouteRegisteredAtConfiguredPath(t *testing.T) {
	hostTestInbound(t, hostTestStream)
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	g := engine.Group("/")
	NewSUBController(g, "/sub/", "/json/", "/clash/", "/singbox/", false, false, true, false, true, "-ieo", "12", "", "", "", "", "", "", "", "", false, "", "")
	found := false
	for _, r := range engine.Routes() {
		if r.Method == "GET" && r.Path == "/singbox/:subid" {
			found = true
		}
	}
	if !found {
		t.Fatalf("sing-box route not registered at /singbox/:subid: %v", engine.Routes())
	}
}
