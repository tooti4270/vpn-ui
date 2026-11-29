package sub

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func databaseInitHop(t *testing.T) error {
	t.Helper()
	return database.InitDB(filepath.Join(t.TempDir(), "hop.db"))
}

func databaseCreateHop(ib *model.Inbound) error {
	return database.GetDB().Create(ib).Error
}

// Port hopping (1.9): settings round-trip, and every delivery format
// carrying the range — with no-hop output unchanged.

func hopTestInbound(settings string) *model.Inbound {
	return &model.Inbound{
		Id: 99, Remark: "HY", Enable: true, Port: 443, Protocol: model.Hysteria,
		Listen:         "203.0.113.10",
		Settings:       settings,
		StreamSettings: `{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"example.com"}}`,
	}
}

const hopSettings = `{"version":2,"hopPorts":"20000:20100","hopInterval":30,"clients":[{"auth":"authpw","email":"u@test","enable":true}]}`
const noHopSettings = `{"version":2,"clients":[{"auth":"authpw","email":"u@test","enable":true}]}`

func TestInboundHopRoundTrip(t *testing.T) {
	h, ok := inboundHop(hopTestInbound(hopSettings))
	if !ok || h.Start != 20000 || h.End != 20100 || h.Interval != 30 {
		t.Errorf("inboundHop = %+v, %v; want 20000:20100/30", h, ok)
	}
	if h.colon() != "20000:20100" || h.hyphen() != "20000-20100" {
		t.Errorf("formats = %q/%q", h.colon(), h.hyphen())
	}
	if _, ok := inboundHop(hopTestInbound(noHopSettings)); ok {
		t.Error("no-hop settings must report ok=false")
	}
	for _, bad := range []string{"20100:20000", "0:100", "abc", "20000", "20000:70000"} {
		s := `{"version":2,"hopPorts":"` + bad + `","clients":[]}`
		if _, ok := inboundHop(hopTestInbound(s)); ok {
			t.Errorf("hopPorts %q must be rejected", bad)
		}
	}
}

func TestHysteriaHopClash(t *testing.T) {
	s := NewSubClashService(NewSubService(false, "-ieo"))
	proxy := s.buildHysteriaProxy(hopTestInbound(hopSettings), model.Client{Auth: "authpw", Email: "u@test"}, "")
	if proxy["ports"] != "20000:20100" || proxy["hop-interval"] != 30 {
		t.Errorf("clash hop = %v/%v; want ports 20000:20100, hop-interval 30", proxy["ports"], proxy["hop-interval"])
	}
	plain := s.buildHysteriaProxy(hopTestInbound(noHopSettings), model.Client{Auth: "authpw", Email: "u@test"}, "")
	if _, has := plain["ports"]; has {
		t.Error("no-hop clash proxy must not carry ports")
	}
}

func TestHysteriaHopSingbox(t *testing.T) {
	s := NewSubSingboxService(NewSubService(false, "-ieo"))
	ob := s.buildOutbound(hopTestInbound(hopSettings), model.Client{Auth: "authpw", Email: "u@test"}, map[string]any{"security": "tls"}, nil, "HY")
	if ob == nil {
		t.Fatal("sing-box outbound nil")
	}
	ports, _ := ob["server_ports"].([]string)
	if len(ports) != 1 || ports[0] != "20000:20100" || ob["hop_interval"] != "30s" {
		t.Errorf("sing-box hop = %v/%v; want [20000:20100]/30s", ob["server_ports"], ob["hop_interval"])
	}
	plain := s.buildOutbound(hopTestInbound(noHopSettings), model.Client{Auth: "authpw", Email: "u@test"}, map[string]any{"security": "tls"}, nil, "HY")
	if _, has := plain["server_ports"]; has {
		t.Error("no-hop sing-box outbound must not carry server_ports")
	}
}

func TestHysteriaHopXrayJSON(t *testing.T) {
	s := &SubJsonService{}
	out := s.genHy(hopTestInbound(hopSettings), map[string]any{}, model.Client{Auth: "authpw", Email: "u@test"})
	var decoded map[string]any
	if err := json.Unmarshal(out, &decoded); err != nil {
		t.Fatalf("genHy output: %v", err)
	}
	stream, _ := decoded["streamSettings"].(map[string]any)
	fm, _ := stream["finalmask"].(map[string]any)
	qp, _ := fm["quicParams"].(map[string]any)
	udpHop, _ := qp["udpHop"].(map[string]any)
	if udpHop["ports"] != "20000-20100" {
		t.Errorf("xray udpHop = %v; want ports 20000-20100", udpHop)
	}
	plain := s.genHy(hopTestInbound(noHopSettings), map[string]any{}, model.Client{Auth: "authpw", Email: "u@test"})
	if strings.Contains(string(plain), "udpHop") {
		t.Errorf("no-hop xray output must not carry udpHop: %s", plain)
	}
}

func TestHysteriaHopLink(t *testing.T) {
	ib := hopTestInbound(hopSettings)
	ib.Id = 0
	ib.Tag = "inbound-443"
	ib.Listen = ""
	if err := database_InitForHopTest(t, ib); err != nil {
		t.Fatalf("seed: %v", err)
	}
	s := NewSubService(false, "-ieo")
	link := s.genHysteriaLink(ib, "u@test")
	if !strings.Contains(link, "mport=20000%3A20100") && !strings.Contains(link, "mport=20000:20100") {
		t.Errorf("link must carry mport: %s", link)
	}
	plain := hopTestInbound(noHopSettings)
	plain.Id = 0
	plain.Tag = "inbound-444"
	plain.Port = 444
	plain.Listen = ""
	if err := database_InitForHopTest(t, plain); err != nil {
		t.Fatalf("seed plain: %v", err)
	}
	link2 := s.genHysteriaLink(plain, "u@test")
	if strings.Contains(link2, "mport") {
		t.Errorf("no-hop link must not carry mport: %s", link2)
	}
}

func database_InitForHopTest(t *testing.T, ib *model.Inbound) error {
	t.Helper()
	if err := databaseInitHop(t); err != nil {
		return err
	}
	return databaseCreateHop(ib)
}
