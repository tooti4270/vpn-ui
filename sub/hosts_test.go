package sub

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Host delivery (inbound phase 1.1): one subscription entry per ENABLED
// host, hosts over External Proxy, and — the regression that matters —
// byte-identical links when an inbound has no enabled hosts.

const hostTestUUID = "11111111-1111-1111-1111-111111111111"
const hostTestEmail = "u@test"

func hostTestInbound(t *testing.T, stream string) *model.Inbound {
	t.Helper()
	if err := database.InitDB(filepath.Join(t.TempDir(), "hosts.db")); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	ib := &model.Inbound{
		Remark:         "IB",
		Enable:         true,
		Port:           8443,
		Protocol:       model.VLESS,
		Tag:            "inbound-8443",
		Settings:       `{"clients":[{"id":"` + hostTestUUID + `","email":"` + hostTestEmail + `","enable":true,"subId":"sub1"}]}`,
		StreamSettings: stream,
	}
	if err := database.GetDB().Create(ib).Error; err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	// The global DB handle outlives this test (InitDB swaps it, and the
	// next test that does not InitDB reads through it): leave no hosts
	// behind, or a later test's synthetic inbound with the same id would
	// suddenly fan out per host.
	t.Cleanup(func() {
		database.GetDB().Where("inbound_id = ?", ib.Id).Delete(&model.InboundHost{})
		database.GetDB().Delete(&model.Inbound{}, ib.Id)
	})
	return ib
}

func addHost(t *testing.T, h *model.InboundHost) {
	t.Helper()
	wantEnable := h.Enable
	if err := database.GetDB().Create(h).Error; err != nil {
		t.Fatalf("create host: %v", err)
	}
	if !wantEnable {
		// gorm default:1 swallows a false on Create (see AddHost).
		if err := database.GetDB().Model(model.InboundHost{}).Where("id = ?", h.Id).
			Update("enable", false).Error; err != nil {
			t.Fatalf("disable host: %v", err)
		}
	}
}

const hostTestStream = `{"network":"ws","security":"tls","wsSettings":{"path":"/old","host":"oldhost.example"},"tlsSettings":{"serverName":"old.example","alpn":["h2"],"settings":{"fingerprint":"chrome"}}}`

func hostTestService() *SubService {
	return &SubService{address: "panel.example", remarkModel: "-ieo"}
}

// (a) No hosts: the link is exactly the pre-host golden.
func TestHostDeliveryNoHostsGolden(t *testing.T) {
	ib := hostTestInbound(t, hostTestStream)
	got := hostTestService().genVlessLink(ib, hostTestEmail)
	want := "vless://" + hostTestUUID + "@panel.example:8443?alpn=h2&fp=chrome&host=oldhost.example&path=%2Fold&security=tls&sni=old.example&type=ws#IB-u@test"
	if got != want {
		t.Fatalf("no-host link changed:\n got=%q\nwant=%q", got, want)
	}
}

// (e) No hosts: External Proxy still wins over the panel address.
func TestHostDeliveryExternalProxyStillWinsWithoutHosts(t *testing.T) {
	stream := `{"network":"ws","security":"tls","wsSettings":{"path":"/old","host":"oldhost.example"},"tlsSettings":{"serverName":"old.example","alpn":["h2"],"settings":{"fingerprint":"chrome"}},"externalProxy":[{"forceTls":"same","dest":"ep.example","port":9443,"remark":"EP"}]}`
	ib := hostTestInbound(t, stream)
	got := hostTestService().genVlessLink(ib, hostTestEmail)
	if !strings.Contains(got, "@ep.example:9443") {
		t.Fatalf("external proxy endpoint not used: %q", got)
	}
	if strings.Contains(got, "panel.example") {
		t.Fatalf("panel address leaked into an external-proxy link: %q", got)
	}
}

// (b) One host: its address/port/SNI/path/host/security overrides land.
func TestHostDeliveryOneHostOverrides(t *testing.T) {
	ib := hostTestInbound(t, hostTestStream)
	addHost(t, &model.InboundHost{
		InboundId: ib.Id, Remark: "CDN", Address: "cdn.example", Port: 443,
		SNI: "new.example", HostHeader: "hh.example", Path: "/new",
		Security: "tls", ALPN: "h2,http/1.1", Fingerprint: "firefox",
		AllowInsecure: true, Enable: true, Kind: "standard",
	})
	got := hostTestService().genVlessLink(ib, hostTestEmail)
	for _, want := range []string{
		"@cdn.example:443", "sni=new.example", "path=%2Fnew", "host=hh.example",
		"alpn=h2%2Chttp%2F1.1", "fp=firefox", "allowInsecure=1", "security=tls",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("host link missing %q: %q", want, got)
		}
	}
	if strings.Contains(got, "panel.example") || strings.Contains(got, "old.example") {
		t.Errorf("inbound defaults leaked into the host link: %q", got)
	}
	if n := len(strings.Split(got, "\n")); n != 1 {
		t.Errorf("one host produced %d links: %q", n, got)
	}
}

// (c)+(d) A disabled host is excluded; two enabled hosts produce two
// links in SortOrder (not insertion order).
func TestHostDeliveryDisabledExcludedAndSortOrder(t *testing.T) {
	ib := hostTestInbound(t, hostTestStream)
	addHost(t, &model.InboundHost{InboundId: ib.Id, Remark: "second", Address: "second.example", Enable: true, SortOrder: 2, Kind: "standard"})
	addHost(t, &model.InboundHost{InboundId: ib.Id, Remark: "off", Address: "off.example", Enable: false, SortOrder: 0, Kind: "standard"})
	addHost(t, &model.InboundHost{InboundId: ib.Id, Remark: "first", Address: "first.example", Enable: true, SortOrder: 1, Kind: "standard"})
	got := hostTestService().genVlessLink(ib, hostTestEmail)
	links := strings.Split(got, "\n")
	if len(links) != 2 {
		t.Fatalf("want 2 links, got %d: %q", len(links), got)
	}
	if !strings.Contains(links[0], "@first.example:8443") || !strings.Contains(links[1], "@second.example:8443") {
		t.Fatalf("links not in SortOrder (or port not inherited): %q", got)
	}
	if strings.Contains(got, "off.example") {
		t.Fatalf("disabled host delivered: %q", got)
	}
}

// Hosts take precedence over External Proxy when both exist.
func TestHostDeliveryHostsBeatExternalProxy(t *testing.T) {
	stream := `{"network":"ws","security":"tls","wsSettings":{"path":"/old","host":"oldhost.example"},"tlsSettings":{"serverName":"old.example"},"externalProxy":[{"forceTls":"same","dest":"ep.example","port":9443,"remark":"EP"}]}`
	ib := hostTestInbound(t, stream)
	addHost(t, &model.InboundHost{InboundId: ib.Id, Address: "cdn.example", Enable: true, Kind: "standard"})
	got := hostTestService().genVlessLink(ib, hostTestEmail)
	if !strings.Contains(got, "@cdn.example:8443") || strings.Contains(got, "ep.example") {
		t.Fatalf("hosts did not take precedence over external proxy: %q", got)
	}
}

// The JSON and Clash subs fan out per host too, through the shared
// stream-shaping helper.
func TestHostDeliveryJsonAndClash(t *testing.T) {
	ib := hostTestInbound(t, hostTestStream)
	addHost(t, &model.InboundHost{InboundId: ib.Id, Remark: "CDN", Address: "cdn.example", Port: 443, SNI: "new.example", Enable: true, Kind: "standard"})
	addHost(t, &model.InboundHost{InboundId: ib.Id, Remark: "Direct", Address: "direct.example", Enable: true, SortOrder: 2, Kind: "standard"})

	s := hostTestService()
	client := model.Client{ID: hostTestUUID, Email: hostTestEmail, Enable: true, SubID: "sub1"}

	js := NewSubJsonService("", "", "", "", s)
	configs := js.getConfig(ib, client, "panel.example")
	if len(configs) != 2 {
		t.Fatalf("JSON sub: want 2 configs, got %d", len(configs))
	}
	joined := string(configs[0]) + string(configs[1])
	if !strings.Contains(joined, "cdn.example") || !strings.Contains(joined, "direct.example") {
		t.Fatalf("JSON sub missing host addresses: %s", joined)
	}
	if !strings.Contains(string(configs[0]), "new.example") {
		t.Fatalf("JSON sub missing host SNI: %s", configs[0])
	}

	cs := NewSubClashService(s)
	proxies := cs.getProxies(ib, client, "panel.example")
	if len(proxies) != 2 {
		t.Fatalf("Clash sub: want 2 proxies, got %d: %v", len(proxies), proxies)
	}
	if proxies[0]["server"] != "cdn.example" || proxies[0]["port"] != 443 {
		t.Fatalf("Clash sub: first proxy is not the host endpoint: %v", proxies[0])
	}
	if proxies[0]["servername"] != "new.example" && proxies[0]["sni"] != "new.example" {
		t.Fatalf("Clash sub: host SNI missing: %v", proxies[0])
	}
}
