package sub

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// ShadowTLS delivery (phase 2.9): the sing-box sub gains the shadowtls
// pair (SS outbound detouring through an ST outbound), the raw sub
// gains the v2rayNG ss:// plugin link, and Clash gains no entry
// (mihomo has no shadowtls type).

func shadowtlsSubInbound() *model.Inbound {
	return &model.Inbound{
		Id: 41, Port: 18445, Protocol: model.ShadowTLS, Listen: "vpn.example.com", Remark: "st",
		Settings: `{"clients":[{"email":"alice@example.com","password":"ss-alice-pw","shadowTlsPassword":"st-alice-pw","enable":true}],` +
			`"handshakeServer":"example.com","handshakePort":443,"handshakePassword":"st-global-pw","method":"aes-128-gcm","detourPassword":""}`,
	}
}

func TestSingboxShadowTLSPair(t *testing.T) {
	s := &SubSingboxService{}
	ib := shadowtlsSubInbound()
	client := model.Client{Email: "alice@example.com", Password: "ss-alice-pw", ShadowTlsPassword: "st-alice-pw"}
	ob := s.buildOutbound(ib, client, map[string]any{}, nil, "st")
	if ob == nil {
		t.Fatal("shadowtls outbound dropped")
	}
	if ob["type"] != "shadowsocks" || ob["method"] != "aes-128-gcm" || ob["password"] != "ss-alice-pw" {
		t.Errorf("ss outbound = %v", ob)
	}
	spec, _ := ob["_detourSpec"].(map[string]any)
	if spec == nil {
		t.Fatalf("no _detourSpec on %v", ob)
	}
	if spec["type"] != "shadowtls" || spec["version"] != 3 || spec["password"] != "st-alice-pw" {
		t.Errorf("st spec = %v", spec)
	}
	if spec["server"] != "vpn.example.com" || spec["server_port"] != 18445 {
		t.Errorf("st spec endpoint = %v:%v", spec["server"], spec["server_port"])
	}
	if tls, _ := spec["tls"].(map[string]any); tls["server_name"] != "example.com" {
		t.Errorf("st spec tls = %v", spec["tls"])
	}
}

func TestGenShadowTlsLink(t *testing.T) {
	s := &SubService{address: "vpn.example.com", remarkModel: "-i"}
	got := s.genShadowTlsLink(shadowtlsSubInbound(), "alice@example.com")
	u, err := url.Parse(got)
	if err != nil {
		t.Fatalf("link does not parse: %v (%s)", err, got)
	}
	if u.Scheme != "ss" || u.Host != "vpn.example.com:18445" {
		t.Errorf("link head = %s", got)
	}
	userinfo, err := base64.RawURLEncoding.DecodeString(u.User.String())
	if err != nil || string(userinfo) != "aes-128-gcm:ss-alice-pw" {
		t.Errorf("userinfo = %q, err %v", userinfo, err)
	}
	q := u.Query()
	if q.Get("plugin") != "shadow-tls" {
		t.Errorf("plugin = %q", q.Get("plugin"))
	}
	opts := q.Get("plugin-opts")
	if !strings.Contains(opts, "host=example.com") || !strings.Contains(opts, "password=st-alice-pw") ||
		!strings.Contains(opts, "version=3") {
		t.Errorf("plugin-opts = %q", opts)
	}
}

func TestSingboxPairJSONRoundTrip(t *testing.T) {
	// The pair must survive JSON marshalling (the sub is JSON): the
	// _detourSpec key is an ordinary map entry until GetSingboxFor
	// promotes it.
	s := &SubSingboxService{}
	ob := s.buildOutbound(shadowtlsSubInbound(),
		model.Client{Email: "alice@example.com", Password: "ss-alice-pw", ShadowTlsPassword: "st-alice-pw"},
		map[string]any{}, nil, "st")
	b, err := json.Marshal(ob)
	if err != nil || !strings.Contains(string(b), "_detourSpec") {
		t.Errorf("pair marshals = %s, err %v", b, err)
	}
}
