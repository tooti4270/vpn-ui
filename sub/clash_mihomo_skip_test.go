package sub

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	yaml "github.com/goccy/go-yaml"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Clash mihomo parse gate (2026-11-29, Ali's decision): the delivered
// Clash file carried two shapes the mihomo builds subscribers run
// cannot parse at all — a hysteria2 proxy with obfs gecko and a
// trusttunnel proxy — and mihomo answers an unknown shape by rejecting
// the ENTIRE file, so no Clash app could import the subscription.
// buildProxy now withholds exactly those two shapes from the Clash
// format only; the raw and sing-box formats are untouched (gecko and
// trusttunnel both work there). These tests pin the delivered
// document, the gate's exact scope, and the untouched formats.

func clashSkipSeedDB(t *testing.T, ibs ...*model.Inbound) {
	t.Helper()
	if err := database.InitDB(filepath.Join(t.TempDir(), "clashskip.db")); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	for _, ib := range ibs {
		if err := database.GetDB().Create(ib).Error; err != nil {
			t.Fatalf("create inbound %q: %v", ib.Remark, err)
		}
	}
	t.Cleanup(func() {
		for _, ib := range ibs {
			database.GetDB().Where("inbound_id = ?", ib.Id).Delete(&model.InboundHost{})
			database.GetDB().Delete(&model.Inbound{}, ib.Id)
		}
	})
}

func clashSkipHy2Inbound(remark string, port int, mask string) *model.Inbound {
	stream := `{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"example.com"}`
	if mask != "" {
		stream += `,"finalmask":{"udp":[{"type":"` + mask + `","settings":{"password":"` + mask + `-obfs-pw"}}]}`
	}
	stream += `}`
	return &model.Inbound{
		Remark: remark, Enable: true, Port: port, Protocol: model.Hysteria,
		Tag:            "inbound-" + remark,
		Listen:         "203.0.113.10",
		Settings:       `{"version":2,"clients":[{"auth":"authpw","email":"u@test","enable":true,"subId":"sub1"}]}`,
		StreamSettings: stream,
	}
}

func clashSkipTrustTunnelInbound() *model.Inbound {
	return &model.Inbound{
		Remark: "TT", Enable: true, Port: 31018, Protocol: model.TrustTunnel,
		Tag:      "inbound-TT",
		Listen:   "vpn.example.com",
		Settings: `{"hostname":"tt.example.com","clients":[{"email":"tt@example.com","password":"tt-pass-1","enable":true,"subId":"sub1"}]}`,
	}
}

func clashSkipTrojanInbound() *model.Inbound {
	return &model.Inbound{
		Remark: "TJ", Enable: true, Port: 31003, Protocol: model.Trojan,
		Tag:            "inbound-TJ",
		Listen:         "203.0.113.10",
		Settings:       `{"clients":[{"password":"pw123","email":"u@test","enable":true,"subId":"sub1"}],"fallbacks":[]}`,
		StreamSettings: `{"network":"tcp","security":"tls","tlsSettings":{"serverName":"example.com"}}`,
	}
}

// The gate's scope is exactly the two approved shapes — nothing wider.
func TestClashMihomoGateScope(t *testing.T) {
	cases := []struct {
		name  string
		proxy map[string]any
		want  bool
	}{
		{"trusttunnel", map[string]any{"type": "trusttunnel"}, true},
		{"hy2 gecko", map[string]any{"type": "hysteria2", "obfs": "gecko"}, true},
		{"hy2 salamander stays", map[string]any{"type": "hysteria2", "obfs": "salamander"}, false},
		{"hy2 plain stays", map[string]any{"type": "hysteria2"}, false},
		{"hy1 gecko out of scope", map[string]any{"type": "hysteria", "obfs": "gecko"}, false},
		{"trojan stays", map[string]any{"type": "trojan"}, false},
		{"wireguard stays", map[string]any{"type": "wireguard"}, false},
		{"vless stays", map[string]any{"type": "vless"}, false},
	}
	for _, c := range cases {
		if got := clashProxyMihomoCannotParse(c.proxy); got != c.want {
			t.Errorf("%s: gate = %v, want %v", c.name, got, c.want)
		}
	}
}

// buildProxy level: the gecko shape is withheld, its salamander and
// plain twins are not — the skip follows the emitted obfs, not the
// protocol.
func TestClashBuildProxyGeckoWithheld(t *testing.T) {
	cs := NewSubClashService(NewSubService(false, "-ieo"))
	client := model.Client{Auth: "authpw", Email: "u@test"}

	if p := cs.buildProxy(clashSkipHy2Inbound("HYG", 31010, "gecko"), client, map[string]any{}, ""); p != nil {
		t.Fatalf("gecko hy2 proxy must be withheld from Clash, got %v", p)
	}
	p := cs.buildProxy(clashSkipHy2Inbound("HYS", 31009, "salamander"), client, map[string]any{}, "")
	if p == nil {
		t.Fatal("salamander hy2 proxy must stay in Clash")
	}
	if p["type"] != "hysteria2" || p["obfs"] != "salamander" || p["obfs-password"] != "salamander-obfs-pw" {
		t.Errorf("salamander proxy shape changed: %v", p)
	}
	p = cs.buildProxy(clashSkipHy2Inbound("HY0", 31008, ""), client, map[string]any{}, "")
	if p == nil {
		t.Fatal("plain hy2 proxy must stay in Clash")
	}
	if _, hasObfs := p["obfs"]; hasObfs {
		t.Errorf("plain hy2 proxy gained an obfs: %v", p)
	}
}

// Document level: one subscription holding all five inbounds yields a
// Clash file with exactly the three parseable proxies — no gecko, no
// trusttunnel, everything else untouched.
func TestClashDocumentDropsGeckoAndTrustTunnelOnly(t *testing.T) {
	clashSkipSeedDB(t,
		clashSkipHy2Inbound("HYG", 31010, "gecko"),
		clashSkipHy2Inbound("HYS", 31009, "salamander"),
		clashSkipHy2Inbound("HY0", 31008, ""),
		clashSkipTrustTunnelInbound(),
		clashSkipTrojanInbound(),
	)
	svc := NewSubClashService(hostTestService())
	raw, _, err := svc.GetClash("sub1", "panel.example")
	if err != nil {
		t.Fatalf("GetClash: %v", err)
	}
	if strings.Contains(raw, "gecko") {
		t.Errorf("clash document still mentions gecko:\n%s", raw)
	}
	if strings.Contains(raw, "trusttunnel") {
		t.Errorf("clash document still mentions trusttunnel:\n%s", raw)
	}
	var doc ClashConfig
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("clash document does not parse back: %v", err)
	}
	if len(doc.Proxies) != 3 {
		t.Fatalf("want exactly 3 proxies (trojan + salamander + plain hy2), got %d: %v", len(doc.Proxies), doc.Proxies)
	}
	var hy2, trojan int
	for _, p := range doc.Proxies {
		switch p["type"] {
		case "hysteria2":
			hy2++
			if p["obfs"] == "gecko" {
				t.Errorf("gecko proxy survived: %v", p)
			}
		case "trojan":
			trojan++
		default:
			t.Errorf("unexpected proxy in clash document: %v", p)
		}
	}
	if hy2 != 2 || trojan != 1 {
		t.Errorf("proxy mix = %d hy2 + %d trojan, want 2 + 1", hy2, trojan)
	}
}

// The other formats are NOT part of the drop: the raw sub keeps both
// the gecko link and the tt:// link, and the sing-box sub keeps the
// gecko outbound, for the very same inbounds.
func TestRawAndSingboxKeepGeckoAndTrustTunnel(t *testing.T) {
	t.Setenv("VPNUI_BIN_FOLDER", t.TempDir())
	clashSkipSeedDB(t,
		clashSkipHy2Inbound("HYG", 31010, "gecko"),
		clashSkipTrustTunnelInbound(),
	)

	links, _, _, err := hostTestService().GetSubs("sub1", "panel.example")
	if err != nil {
		t.Fatalf("GetSubs: %v", err)
	}
	var sawGecko, sawTT bool
	for _, l := range links {
		if strings.Contains(l, "obfs=gecko") && strings.Contains(l, "obfs-password=gecko-obfs-pw") {
			sawGecko = true
		}
		if strings.HasPrefix(l, "tt://") {
			sawTT = true
		}
	}
	if !sawGecko {
		t.Errorf("raw sub lost the gecko hysteria link: %v", links)
	}
	if !sawTT {
		t.Errorf("raw sub lost the trusttunnel link: %v", links)
	}

	raw, _, err := NewSubSingboxService(hostTestService()).GetSingbox("sub1", "panel.example")
	if err != nil {
		t.Fatalf("GetSingbox: %v", err)
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatalf("sing-box document does not parse: %v", err)
	}
	outbounds, _ := cfg["outbounds"].([]any)
	var sawSingboxGecko bool
	for _, o := range outbounds {
		ob, _ := o.(map[string]any)
		if ob["type"] != "hysteria2" {
			continue
		}
		if obfs, _ := ob["obfs"].(map[string]any); obfs["type"] == "gecko" && obfs["password"] == "gecko-obfs-pw" {
			sawSingboxGecko = true
		}
	}
	if !sawSingboxGecko {
		t.Errorf("sing-box sub lost the gecko outbound: %s", raw)
	}
}
