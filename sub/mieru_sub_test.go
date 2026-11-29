package sub

import (
	"net/url"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Mieru delivery (phase 2.10): the raw sub gains a mierus:// link for
// the official client; the sing-box sub gains nothing (upstream
// sing-box has no mieru outbound), Clash gains nothing (mihomo's mieru
// interop with mita 3.40.0 was proven broken), and the Xray-JSON sub
// gains nothing (no core has a mieru outbound).

func mieruSubInbound() *model.Inbound {
	return &model.Inbound{
		Id: 43, Port: 12012, Protocol: model.Mieru, Listen: "vpn.example.com", Remark: "mi",
		Settings: `{"transport":"tcp","clients":[{"email":"mieru@example.com","password":"mieru-pass-1","enable":true}]}`,
	}
}

func TestMieruRawLink(t *testing.T) {
	s := &SubService{remarkModel: "-i"}
	ib := mieruSubInbound()
	link := s.genMieruLink(ib, "mieru@example.com")
	if link == "" {
		t.Fatal("mieru link dropped")
	}
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "mierus" || u.Host != "vpn.example.com" {
		t.Errorf("link authority = %q", link)
	}
	user, pass, _ := strings.Cut(u.User.String(), ":")
	_ = user
	if u.User.Username() != "mieru@example.com" || pass == "" {
		t.Errorf("link userinfo = %q", u.User.String())
	}
	if pw, _ := u.User.Password(); pw != "mieru-pass-1" {
		t.Errorf("link password = %q", pw)
	}
	q := u.Query()
	if q.Get("port") != "12012" || q.Get("protocol") != "TCP" || q.Get("profile") != "default" {
		t.Errorf("link query = %q, want port=12012 protocol=TCP profile=default", u.RawQuery)
	}
	// UDP inbound advertises UDP.
	ib.Settings = `{"transport":"udp","clients":[{"email":"mieru@example.com","password":"mieru-pass-1","enable":true}]}`
	if link := s.genMieruLink(ib, "mieru@example.com"); !strings.Contains(link, "protocol=UDP") {
		t.Errorf("udp link = %q", link)
	}
	// A client without a password gets no link.
	ib.Settings = `{"transport":"tcp","clients":[{"email":"mieru@example.com","password":"","enable":true}]}`
	if link := s.genMieruLink(ib, "mieru@example.com"); link != "" {
		t.Errorf("passwordless link emitted: %q", link)
	}
}

func TestMieruSkippedInOtherSubs(t *testing.T) {
	ib := mieruSubInbound()
	client := model.Client{Email: "mieru@example.com", Password: "mieru-pass-1"}
	sb := &SubSingboxService{}
	if ob := sb.buildOutbound(ib, client, map[string]any{}, nil, "mi"); ob != nil {
		t.Errorf("sing-box mieru outbound emitted: %v", ob)
	}
	cs := &SubClashService{SubService: &SubService{remarkModel: "-i"}}
	if p := cs.buildProxy(ib, client, map[string]any{}, ""); p != nil {
		t.Errorf("clash mieru entry emitted: %v", p)
	}
	js := &SubJsonService{}
	if cfg := js.getConfig(ib, client, "vpn.example.com"); cfg != nil {
		t.Errorf("xray-json mieru config emitted: %v", cfg)
	}
}
