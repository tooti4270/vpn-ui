package sub

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Gecko obfs (fix section 1): every delivery format a real client can
// speak carries the gecko parameters; the Xray-JSON format — whose
// clients cannot — skips the inbound entirely.

func geckoSubInbound() *model.Inbound {
	return &model.Inbound{
		Id: 77, Remark: "HYG", Enable: true, Port: 24443, Protocol: model.Hysteria,
		Listen:   "203.0.113.10",
		Settings: `{"version":2,"clients":[{"auth":"authpw","email":"u@test","enable":true}]}`,
		StreamSettings: `{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"example.com"},` +
			`"finalmask":{"udp":[{"type":"gecko","settings":{"password":"gecko-obfs-pw","minPacketSize":512,"maxPacketSize":1200}}]}}`,
	}
}

func TestGeckoLink(t *testing.T) {
	ib := geckoSubInbound()
	ib.Id = 0
	ib.Tag = "inbound-24443"
	ib.Listen = ""
	if err := database_InitForHopTest(t, ib); err != nil {
		t.Fatalf("seed: %v", err)
	}
	s := NewSubService(false, "-ieo")
	link := s.genHysteriaLink(ib, "u@test")
	if !strings.Contains(link, "obfs=gecko") {
		t.Errorf("link must carry obfs=gecko: %s", link)
	}
	if !strings.Contains(link, "obfs-password=gecko-obfs-pw") {
		t.Errorf("link must carry the gecko password: %s", link)
	}
	if strings.Contains(link, "salamander") {
		t.Errorf("gecko link must not mention salamander: %s", link)
	}
}

func TestGeckoClash(t *testing.T) {
	s := NewSubClashService(NewSubService(false, "-ieo"))
	proxy := s.buildHysteriaProxy(geckoSubInbound(), model.Client{Auth: "authpw", Email: "u@test"}, "")
	if proxy["obfs"] != "gecko" || proxy["obfs-password"] != "gecko-obfs-pw" {
		t.Errorf("clash obfs = %v/%v; want gecko/gecko-obfs-pw", proxy["obfs"], proxy["obfs-password"])
	}
}

func TestGeckoSingboxOutbound(t *testing.T) {
	ib := geckoSubInbound()
	var stream map[string]any
	if err := json.Unmarshal([]byte(ib.StreamSettings), &stream); err != nil {
		t.Fatal(err)
	}
	s := NewSubSingboxService(NewSubService(false, "-ieo"))
	ob := s.buildOutbound(ib, model.Client{Auth: "authpw", Email: "u@test"}, stream, nil, "HYG")
	if ob == nil {
		t.Fatal("sing-box outbound nil")
	}
	obfs, _ := ob["obfs"].(map[string]any)
	if obfs["type"] != "gecko" || obfs["password"] != "gecko-obfs-pw" ||
		obfs["min_packet_size"] != 512 || obfs["max_packet_size"] != 1200 {
		t.Errorf("sing-box obfs = %v", ob["obfs"])
	}
}

func TestGeckoJsonSkipped(t *testing.T) {
	if err := databaseInitHop(t); err != nil {
		t.Fatalf("db: %v", err)
	}
	s := NewSubJsonService("", "", "", "", NewSubService(false, "-ieo"))
	client := model.Client{Auth: "authpw", Email: "u@test"}
	if got := s.getConfig(geckoSubInbound(), client, "example.com"); got != nil {
		t.Errorf("gecko inbound must be skipped in the Xray-JSON sub, got %s", got)
	}
	// The salamander twin (core-served) still gets a JSON entry.
	sal := geckoSubInbound()
	sal.StreamSettings = strings.Replace(sal.StreamSettings, `"type":"gecko"`, `"type":"salamander"`, 1)
	if got := s.getConfig(sal, client, "example.com"); got == nil {
		t.Error("salamander inbound lost its Xray-JSON entry")
	}
}
