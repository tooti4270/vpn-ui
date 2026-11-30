package sub

import (
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// TrustTunnel delivery (phase 2.11): the raw sub gains a tt:// deep
// link for the official client (built by the service layer from the
// inbound's persisted endpoint certificate — hence the temp bin folder
// the cert is materialised into), the Clash builder produces a mihomo
// entry shape (proven live against the pinned endpoint in the
// phase-2.11 battery), and the sing-box + Xray-JSON subs gain nothing
// (neither has a trusttunnel outbound).
//
// Since 2026-11-29 the Clash DOCUMENT no longer carries the entry:
// the mihomo builds subscribers run do not know the trusttunnel type
// and reject the whole file over it, so buildProxy's parse gate
// withholds it (Ali's decision). The builder below stays pinned —
// TestTrustTunnelProxyShape — and the gate is pinned in
// clash_mihomo_skip_test.go.

func trusttunnelSubInbound() *model.Inbound {
	return &model.Inbound{
		Id: 44, Port: 12015, Protocol: model.TrustTunnel, Listen: "vpn.example.com", Remark: "tt",
		Settings: `{"hostname":"tt.example.com","clients":[{"email":"tt@example.com","password":"tt-pass-1","enable":true}]}`,
	}
}

func TestTrustTunnelRawLink(t *testing.T) {
	t.Setenv("VPNUI_BIN_FOLDER", t.TempDir())
	s := &SubService{remarkModel: "-i"}
	ib := trusttunnelSubInbound()
	link := s.genTrustTunnelLink(ib, "tt@example.com")
	if !strings.HasPrefix(link, "tt://?") {
		t.Fatalf("trusttunnel link = %q, want a tt:// deep link", link)
	}
	// The payload is unpadded base64url: no query separators, no
	// fragment machinery may ride it.
	if strings.ContainsAny(link, "&#=") {
		t.Errorf("link carries params/fragment/padding it must not: %q", link)
	}
	// A client without a password gets no link.
	ib.Settings = `{"hostname":"tt.example.com","clients":[{"email":"tt@example.com","password":"","enable":true}]}`
	if link := s.genTrustTunnelLink(ib, "tt@example.com"); link != "" {
		t.Errorf("passwordless link emitted: %q", link)
	}
}

// TestTrustTunnelClashWithheld pins Ali's 2026-11-29 decision: the
// trusttunnel shape never reaches the Clash document, because the
// mihomo builds in the field reject the entire file over the unknown
// type. The raw tt:// link above is the delivery.
func TestTrustTunnelClashWithheld(t *testing.T) {
	ib := trusttunnelSubInbound()
	client := model.Client{Email: "tt@example.com", Password: "tt-pass-1"}
	cs := &SubClashService{SubService: &SubService{remarkModel: "-i"}}
	if p := cs.buildProxy(ib, client, map[string]any{}, ""); p != nil {
		t.Fatalf("clash trusttunnel entry must be withheld by the parse gate, got %v", p)
	}
}

// TestTrustTunnelProxyShape keeps the builder itself pinned: the
// shape it produces was proven live against the pinned endpoint, and
// it is what the Clash document will carry again for a mihomo
// generation that knows the type (the gate is shape-based, so
// removing the type from clashProxyMihomoCannotParse restores it).
func TestTrustTunnelProxyShape(t *testing.T) {
	ib := trusttunnelSubInbound()
	client := model.Client{Email: "tt@example.com", Password: "tt-pass-1"}
	cs := &SubClashService{SubService: &SubService{remarkModel: "-i"}}
	p := cs.buildTrustTunnelProxy(ib, client, "")
	if p == nil {
		t.Fatal("trusttunnel proxy shape dropped — mihomo interop was proven live")
	}
	if p["type"] != "trusttunnel" || p["username"] != "tt@example.com" || p["password"] != "tt-pass-1" {
		t.Errorf("clash entry identity wrong: %v", p)
	}
	// The two load-bearing fields from the live battery: the SNI must
	// name the endpoint's TLS hostname, and cert verification must be
	// off for the panel's self-signed cert.
	if p["sni"] != "tt.example.com" {
		t.Errorf("clash entry sni = %v, want tt.example.com", p["sni"])
	}
	if p["skip-cert-verify"] != true {
		t.Errorf("clash entry skip-cert-verify = %v, want true", p["skip-cert-verify"])
	}
	if p["port"] != 12015 {
		t.Errorf("clash entry port = %v, want 12015", p["port"])
	}
}

func TestTrustTunnelSkippedInSingboxAndJsonSubs(t *testing.T) {
	ib := trusttunnelSubInbound()
	client := model.Client{Email: "tt@example.com", Password: "tt-pass-1"}
	sb := &SubSingboxService{}
	if ob := sb.buildOutbound(ib, client, map[string]any{}, nil, "tt"); ob != nil {
		t.Errorf("sing-box trusttunnel outbound emitted: %v", ob)
	}
	js := &SubJsonService{}
	if cfg := js.getConfig(ib, client, "vpn.example.com"); cfg != nil {
		t.Errorf("xray-json trusttunnel config emitted: %v", cfg)
	}
}
