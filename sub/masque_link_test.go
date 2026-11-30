package sub

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// MASQUE share-link and JSON-outbound shape (inbound phase 2.4).
//
// The browser link below was produced by running the SHIPPED
// web/assets/js/model/inbound.js under Node against the same inbound
// (Inbound.fromJson + genLink), not by reading either generator.
//
// The two generators agree on everything a client can act on — scheme,
// userinfo, host, the parameter SET and the remark — and differ in
// exactly one byte-level way, which is pinned here rather than papered
// over: the path's `*` characters. Go's url.Values.Encode escapes them
// (%2A); the browser's URLSearchParams leaves them raw. Both forms decode
// to the identical path, and the server compares the decoded path, so no
// client can tell them apart. (This is the same class of divergence the
// anytls generators carry; byte parity was achievable for naive only
// because its parameter values contain no `*`.) The test therefore
// compares the two links DECODED, field by field: a parameter added on
// one side only, or a different userinfo, still fails it.
//
// remarkModel "-i" keeps the fragment to the inbound remark, which is
// what the browser caller passes genMasqueLink directly.

func masqueInbound() *model.Inbound {
	return &model.Inbound{
		Id: 1, Port: 8443, Protocol: model.MASQUE, Remark: "mq",
		Settings:       `{"clients":[{"email":"alice@example.com","password":"p@ss:w/rd","enable":true}],"address":["10.14.0.1/24","fd14::1/64"],"mtu":0}`,
		StreamSettings: `{"network":"masque","security":"tls","masqueSettings":{"path":"/.well-known/masque/ip/*/*/"},"tlsSettings":{"serverName":"mq.example.com","alpn":["h3","h2"]}}`,
	}
}

func TestGenMasqueLinkParity(t *testing.T) {
	s := &SubService{address: "vpn.example.com", remarkModel: "-i"}

	got := s.genMasqueLink(masqueInbound(), "alice@example.com")
	// The browser's bytes for the same inbound and account.
	browser := "masque://alice%40example.com:p%40ss%3Aw%2Frd@vpn.example.com:8443" +
		"?alpn=h3%2Ch2&path=%2F.well-known%2Fmasque%2Fip%2F*%2F*%2F&security=tls&sni=mq.example.com#mq"

	gotURL, err := url.Parse(got)
	if err != nil {
		t.Fatalf("Go link does not parse: %v (%s)", err, got)
	}
	wantURL, err := url.Parse(browser)
	if err != nil {
		t.Fatalf("browser link does not parse: %v (%s)", err, browser)
	}
	if gotURL.Scheme != wantURL.Scheme || gotURL.Host != wantURL.Host || gotURL.Fragment != wantURL.Fragment {
		t.Errorf("link heads differ:\n  go:      %s\n  browser: %s", got, browser)
	}
	if gotURL.User.String() != wantURL.User.String() {
		t.Errorf("userinfo differs: go %q, browser %q", gotURL.User.String(), wantURL.User.String())
	}
	gotQuery, wantQuery := gotURL.Query(), wantURL.Query()
	if len(gotQuery) != len(wantQuery) {
		t.Fatalf("query parameter sets differ: go %v, browser %v", gotQuery, wantQuery)
	}
	for key, wantVals := range wantQuery {
		gotVals, ok := gotQuery[key]
		if !ok || len(gotVals) != len(wantVals) || gotVals[0] != wantVals[0] {
			t.Errorf("query[%q]: go %v, browser %v (full go link %s)", key, gotQuery[key], wantVals, got)
		}
	}
}

// The username half of the link is the account's email because that is the
// name the server matches the client's HTTP Basic user against. A link
// built from any other field would parse fine and authenticate as nobody.
func TestGenMasqueLinkUsesEmailAsUsername(t *testing.T) {
	s := &SubService{address: "vpn.example.com", remarkModel: "-i"}
	inbound := masqueInbound()
	inbound.Settings = `{"clients":[{"email":"bob@example.com","password":"pw","enable":true}]}`

	link := s.genMasqueLink(inbound, "bob@example.com")
	if !strings.HasPrefix(link, "masque://bob%40example.com:pw@") {
		t.Errorf("link userinfo is not the account email: %s", link)
	}
	// No stored masqueSettings.path: the link must still carry the default,
	// because a client that guesses a different path gets a 404.
	parsed, err := url.Parse(link)
	if err != nil {
		t.Fatalf("link does not parse: %v", err)
	}
	if got := parsed.Query().Get("path"); got != "/.well-known/masque/ip/*/*/" {
		t.Errorf("link path = %q, want the default: %s", got, link)
	}
}

// The Xray-JSON sub's masque outbound: a single endpoint in settings, the
// credential in the transport (masqueSettings.user/pass), the fixed
// network/security pair. This is the exact shape the bundled core accepts
// as a client (`xray run -test` on it returns Configuration OK).
func TestGenMasqueJsonOutbound(t *testing.T) {
	s := &SubService{address: "vpn.example.com", remarkModel: "-i"}
	js := NewSubJsonService("", "", "", "", s)
	client := model.Client{Email: "alice@example.com", Password: "p@ss:w/rd", Enable: true}

	configs := js.getConfig(masqueInbound(), client, "vpn.example.com")
	if len(configs) != 1 {
		t.Fatalf("want 1 config, got %d", len(configs))
	}
	var cfg struct {
		Outbounds []struct {
			Tag      string `json:"tag"`
			Protocol string `json:"protocol"`
			Settings struct {
				Address string `json:"address"`
				Port    int    `json:"port"`
			} `json:"settings"`
			StreamSettings struct {
				Network        string `json:"network"`
				Security       string `json:"security"`
				MasqueSettings struct {
					User string `json:"user"`
					Pass string `json:"pass"`
					Path string `json:"path"`
				} `json:"masqueSettings"`
				TLSSettings struct {
					ServerName string   `json:"serverName"`
					ALPN       []string `json:"alpn"`
				} `json:"tlsSettings"`
			} `json:"streamSettings"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(configs[0], &cfg); err != nil {
		t.Fatalf("config does not parse: %v\n%s", err, configs[0])
	}
	if len(cfg.Outbounds) == 0 {
		t.Fatalf("no outbounds in config:\n%s", configs[0])
	}
	ob := cfg.Outbounds[0]
	if ob.Protocol != "masque" || ob.Settings.Address != "vpn.example.com" || ob.Settings.Port != 8443 {
		t.Errorf("outbound endpoint = %s %s:%d, want masque vpn.example.com:8443", ob.Protocol, ob.Settings.Address, ob.Settings.Port)
	}
	stream := ob.StreamSettings
	if stream.Network != "masque" || stream.Security != "tls" {
		t.Errorf("stream = %s/%s, want masque/tls", stream.Network, stream.Security)
	}
	if stream.MasqueSettings.User != "alice@example.com" || stream.MasqueSettings.Pass != "p@ss:w/rd" {
		t.Errorf("masqueSettings credential = %q/%q, want the account email and password", stream.MasqueSettings.User, stream.MasqueSettings.Pass)
	}
	if stream.MasqueSettings.Path != "/.well-known/masque/ip/*/*/" {
		t.Errorf("masqueSettings.path = %q, want the inbound's path", stream.MasqueSettings.Path)
	}
	if stream.TLSSettings.ServerName != "mq.example.com" || len(stream.TLSSettings.ALPN) != 2 {
		t.Errorf("tlsSettings = %+v, want serverName mq.example.com and the stored ALPN pair", stream.TLSSettings)
	}
}
