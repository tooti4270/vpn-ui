package sub

import (
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Phase 1.4: per-host client settings.

const hostCSTestSettings = `{"mux":{"enabled":true,"concurrency":4,"xudpConcurrency":9,"xudpProxyUDP443":"allow"},"fragment":{"enabled":true,"packets":"tlshello","length":"100-200","interval":"10-20"},"noise":{"enabled":true,"entries":[{"type":"rand","packet":"10-20","delay":"10-16","applyTo":"ip"}]},"ech":{"enabled":true,"configList":"ECHCONFIG=="},"finalmask":{"udp":[{"type":"salamander","settings":{"password":"pw123"}}]}}`

func TestHostClientSettingsValidation(t *testing.T) {
	for _, bad := range []string{
		`{not json`,
		`{"mux":{"enabled":true,"xudpProxyUDP443":"bogus"}}`,
		`{"mux":{"enabled":true,"concurrency":9999}}`,
		`{"noise":{"enabled":true,"entries":[{"type":"bogus","packet":"1-2"}]}}`,
		`{"finalmask":"not-an-object"}`,
		`[]`,
	} {
		if _, err := model.ParseHostClientSettings(bad); err == nil {
			t.Errorf("ParseHostClientSettings(%s) = nil error, want rejection", bad)
		}
	}
	if cs, err := model.ParseHostClientSettings(hostCSTestSettings); err != nil || cs == nil {
		t.Fatalf("valid settings rejected: cs=%v err=%v", cs, err)
	}
	if cs, err := model.ParseHostClientSettings(""); err != nil || cs != nil {
		t.Fatalf("empty settings = (%v, %v), want (nil, nil)", cs, err)
	}
}

func TestHostClientSettingsJsonSub(t *testing.T) {
	ib := hostTestInbound(t, hostTestStream)
	addHost(t, &model.InboundHost{
		InboundId: ib.Id, Remark: "CS", Address: "cs.example", Enable: true, Kind: "standard",
		ClientSettings: hostCSTestSettings,
	})
	s := hostTestService()
	client := model.Client{ID: hostTestUUID, Email: hostTestEmail, Enable: true, SubID: "sub1"}
	js := NewSubJsonService("", "", "", "", s)
	configs := js.getConfig(ib, client, "panel.example")
	if len(configs) != 1 {
		t.Fatalf("want 1 config, got %d", len(configs))
	}
	got := string(configs[0])
	for _, want := range []string{
		`"concurrency": 4`, `"xudpProxyUDP443": "allow"`, // mux on the proxy outbound
		`"packets": "tlshello"`, `"length": "100-200"`, // fragment on the freedom dialer
		`"type": "rand"`,           // noise entry on the freedom dialer
		`"tag": "direct_out"`,      // the dialer outbound itself
		`"dialerProxy": "direct_out"`, // proxy stream sockopt points at it
		`"echConfigList": "ECHCONFIG=="`, // ECH in tlsSettings
		`"finalmask"`, `"salamander"`, // finalmask override in the stream
	} {
		if !strings.Contains(got, want) {
			t.Errorf("JSON sub missing %q:\n%s", want, got)
		}
	}
}

func TestHostClientSettingsClashAndLinks(t *testing.T) {
	ib := hostTestInbound(t, hostTestStream)
	addHost(t, &model.InboundHost{
		InboundId: ib.Id, Remark: "CS", Address: "cs.example", Enable: true, Kind: "standard",
		ClientSettings: hostCSTestSettings,
	})
	s := hostTestService()
	client := model.Client{ID: hostTestUUID, Email: hostTestEmail, Enable: true, SubID: "sub1"}
	cs := NewSubClashService(s)
	proxies := cs.getProxies(ib, client, "panel.example")
	if len(proxies) != 1 {
		t.Fatalf("Clash: want 1 proxy, got %d", len(proxies))
	}
	smux, ok := proxies[0]["smux"].(map[string]any)
	if !ok || smux["enabled"] != true || smux["max-connections"] != 4 {
		t.Errorf("Clash smux missing/wrong: %v", proxies[0]["smux"])
	}
	if _, ok := proxies[0]["ech-opts"].(map[string]any); !ok {
		t.Errorf("Clash ech-opts missing: %v", proxies[0])
	}
	// Raw links carry only what params express: ech + fm (finalmask).
	link := s.genVlessLink(ib, hostTestEmail)
	if !strings.Contains(link, "ech=ECHCONFIG") {
		t.Errorf("raw link missing ech param: %q", link)
	}
	if !strings.Contains(link, "fm=") || !strings.Contains(link, "salamander") {
		t.Errorf("raw link missing fm (finalmask) param: %q", link)
	}
}

func TestHostWithoutClientSettingsUnchanged(t *testing.T) {
	ib := hostTestInbound(t, hostTestStream)
	addHost(t, &model.InboundHost{InboundId: ib.Id, Remark: "Plain", Address: "plain.example", Enable: true, Kind: "standard"})
	s := hostTestService()
	client := model.Client{ID: hostTestUUID, Email: hostTestEmail, Enable: true, SubID: "sub1"}
	js := NewSubJsonService("", "", "", "", s)
	configs := js.getConfig(ib, client, "panel.example")
	if len(configs) != 1 {
		t.Fatalf("want 1 config, got %d", len(configs))
	}
	got := string(configs[0])
	for _, absent := range []string{"direct_out", "echConfigList", "salamander", `"mux"`} {
		if strings.Contains(got, absent) {
			t.Errorf("host without settings leaked %q into JSON sub:\n%s", absent, got)
		}
	}
}
