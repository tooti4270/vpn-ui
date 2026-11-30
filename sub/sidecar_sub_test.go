package sub

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Sidecar delivery (phase 2.5): sing-box gains quic/http outbounds, Clash
// gains http only (mihomo has no quic transport), Xray-JSON skips both,
// and the raw links carry type=quic / type=http with their params.

func sidecarSingboxInbound(network string) *model.Inbound {
	ib := &model.Inbound{
		Id: 21, Port: 18443, Protocol: model.VLESS, Listen: "vpn.example.com",
		Settings: `{"clients":[{"email":"alice@example.com","id":"11111111-1111-1111-1111-111111111111","enable":true}]}`,
	}
	if network == "quic" {
		ib.StreamSettings = `{"network":"quic","security":"tls","tlsSettings":{"serverName":"example.com","alpn":["h2","http/1.1"]}}`
	} else {
		ib.StreamSettings = `{"network":"http","security":"tls","httpSettings":{"host":["example.com"],"path":"/h2path","method":"GET"},"tlsSettings":{"serverName":"example.com","alpn":["h2"]}}`
	}
	return ib
}

func TestSingboxOutboundQuicHTTP(t *testing.T) {
	s := &SubSingboxService{}
	client := model.Client{ID: "11111111-1111-1111-1111-111111111111", Email: "alice@example.com"}

	ib := sidecarSingboxInbound("quic")
	var stream map[string]any
	_ = json.Unmarshal([]byte(ib.StreamSettings), &stream)
	ob := s.buildOutbound(ib, client, stream, nil, "q")
	if ob == nil {
		t.Fatal("quic outbound dropped")
	}
	if tr, _ := ob["transport"].(map[string]any); tr["type"] != "quic" {
		t.Errorf("transport = %v", tr)
	}
	// QUIC pins TLS ALPN to h3 even though the inbound carries H2-era ALPN.
	if tls, _ := ob["tls"].(map[string]any); tls == nil {
		t.Fatal("quic outbound has no tls block")
	} else if alpn, _ := tls["alpn"].([]string); len(alpn) != 1 || alpn[0] != "h3" {
		t.Errorf("quic alpn = %v, want [h3]", tls["alpn"])
	}

	ib = sidecarSingboxInbound("http")
	_ = json.Unmarshal([]byte(ib.StreamSettings), &stream)
	ob = s.buildOutbound(ib, client, stream, nil, "h")
	if ob == nil {
		t.Fatal("http outbound dropped")
	}
	tr, _ := ob["transport"].(map[string]any)
	if tr["type"] != "http" || tr["path"] != "/h2path" || tr["method"] != "GET" {
		t.Errorf("http transport = %v", tr)
	}
	if hosts, _ := tr["host"].([]string); len(hosts) != 1 || hosts[0] != "example.com" {
		t.Errorf("http host = %v", tr["host"])
	}
}

func TestClashSidecarTransports(t *testing.T) {
	s := &SubClashService{}
	stream := map[string]any{
		"httpSettings": map[string]any{"host": []any{"example.com"}, "path": "/h2path", "method": "GET"},
	}
	proxy := map[string]any{"type": "vmess"}
	if !s.applyTransport(proxy, "http", stream) {
		t.Fatal("clash http transport rejected")
	}
	if proxy["network"] != "http" {
		t.Errorf("clash network = %v", proxy["network"])
	}
	if opts, _ := proxy["http-opts"].(map[string]any); opts["path"] == nil {
		t.Errorf("clash http-opts = %v", proxy["http-opts"])
	}
	// mihomo has no quic transport: rejected so the caller skips it.
	if s.applyTransport(map[string]any{"type": "vless"}, "quic", stream) {
		t.Error("clash quic transport accepted, want skip")
	}
}

func TestSidecarLinkParams(t *testing.T) {
	// URL-style links (vless/trojan): type + quic/http params.
	stream := map[string]any{
		"network":      "quic",
		"quicSettings": map[string]any{"security": "aes-128-gcm", "key": "secret", "header": map[string]any{"type": "srtp"}},
	}
	params := map[string]string{}
	applyShareNetworkParams(stream, "quic", params)
	if params["quicSecurity"] != "aes-128-gcm" || params["key"] != "secret" || params["headerType"] != "srtp" {
		t.Errorf("quic link params = %v", params)
	}
	stream = map[string]any{
		"network":      "http",
		"httpSettings": map[string]any{"host": []any{"a.com", "b.com"}, "path": "/h2path"},
	}
	params = map[string]string{}
	applyShareNetworkParams(stream, "http", params)
	if params["host"] != "a.com,b.com" || params["path"] != "/h2path" {
		t.Errorf("http link params = %v", params)
	}

	// Full vless link carries type=quic.
	s := &SubService{address: "vpn.example.com", remarkModel: "-i"}
	ib := &model.Inbound{
		Id: 22, Port: 18443, Protocol: model.VLESS, Remark: "q",
		Settings:       `{"clients":[{"email":"alice@example.com","id":"11111111-1111-1111-1111-111111111111","enable":true}]}`,
		StreamSettings: `{"network":"quic","security":"tls","quicSettings":{"security":"none","key":"","header":{"type":"none"}},"tlsSettings":{"serverName":"example.com","alpn":["h3"]}}`,
	}
	link := s.genVlessLink(ib, "alice@example.com")
	if !strings.Contains(link, "type=quic") {
		t.Errorf("vless link lacks type=quic: %s", link)
	}

	// VMess link object carries net=http + host/path.
	ib2 := &model.Inbound{
		Id: 23, Port: 18444, Protocol: model.VMESS, Remark: "h",
		Settings:       `{"clients":[{"email":"bob@example.com","id":"22222222-2222-2222-2222-222222222222","enable":true}]}`,
		StreamSettings: `{"network":"http","security":"tls","httpSettings":{"host":["example.com"],"path":"/h2path","method":"GET"},"tlsSettings":{"serverName":"example.com"}}`,
	}
	vlink := s.genVmessLink(ib2, "bob@example.com")
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(vlink, "vmess://"))
	if err != nil {
		t.Fatalf("vmess link does not decode: %v", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	if obj["net"] != "http" || obj["host"] != "example.com" || obj["path"] != "/h2path" {
		t.Errorf("vmess obj = %v", obj)
	}
}

func TestJSONSubSkipsSidecar(t *testing.T) {
	s := &SubJsonService{}
	ib := sidecarSingboxInbound("quic")
	if got := s.getConfig(ib, model.Client{ID: "x", Email: "alice@example.com"}, "vpn.example.com"); got != nil {
		t.Errorf("Xray-JSON emitted a sidecar config: %v", got)
	}
}
