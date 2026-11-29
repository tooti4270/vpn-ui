package sub

import (
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Snell delivery (phase 2.9): the sing-box sub gains a snell outbound
// (shared PSK + per-client userkey), and the raw sub gains nothing
// (no snell share link exists in any client ecosystem). Clash gains
// NOTHING either (phase 2.10 rider): it used to emit a PSK-only entry,
// but a plain-PSK client was PROVEN unable to authenticate to a
// users[] snell server — the multi-user service requires the userkey
// every panel client carries — so the entry could never connect and
// emitting it violated the no-fake rule. The sing-box sub remains the
// working Snell delivery.

func snellSubInbound() *model.Inbound {
	return &model.Inbound{
		Id: 42, Port: 18448, Protocol: model.Snell, Listen: "vpn.example.com", Remark: "sn",
		Settings: `{"clients":[{"email":"snell@example.com","snellUserkey":"userkey-snell-1","enable":true}],"psk":"snell-shared-psk","obfsMode":"http"}`,
	}
}

func TestSingboxSnellOutbound(t *testing.T) {
	s := &SubSingboxService{}
	ib := snellSubInbound()
	client := model.Client{Email: "snell@example.com", SnellUserkey: "userkey-snell-1"}
	ob := s.buildOutbound(ib, client, map[string]any{}, nil, "sn")
	if ob == nil {
		t.Fatal("snell outbound dropped")
	}
	if ob["type"] != "snell" || ob["version"] != 4 || ob["psk"] != "snell-shared-psk" ||
		ob["userkey"] != "userkey-snell-1" || ob["obfs_mode"] != "http" {
		t.Errorf("snell outbound = %v", ob)
	}
	// A client without a userkey cannot be served by a users[] server.
	if ob := s.buildOutbound(ib, model.Client{Email: "snell@example.com"}, map[string]any{}, nil, "sn"); ob != nil {
		t.Errorf("userkey-less snell outbound emitted: %v", ob)
	}
}

func TestClashSnellEntry(t *testing.T) {
	s := &SubClashService{SubService: &SubService{remarkModel: "-i"}}
	ib := snellSubInbound()
	ib.Remark = "sn"
	client := model.Client{Email: "snell@example.com", SnellUserkey: "userkey-snell-1"}
	// No Clash snell entry at all (phase-2.10 rider): mihomo's snell
	// client has no userkey field, and a plain-PSK client cannot
	// authenticate to the panel's users[] snell server, so the old
	// PSK-only entry was a dead entry. The sing-box sub above is the
	// working delivery.
	if p := s.buildProxy(ib, client, map[string]any{}, ""); p != nil {
		t.Errorf("clash snell entry emitted (dead PSK-only entry): %v", p)
	}
	// ShadowTLS has no Clash entry at all.
	if p := s.buildProxy(shadowtlsSubInbound(), model.Client{Email: "alice@example.com"}, map[string]any{}, ""); p != nil {
		t.Errorf("shadowtls clash entry emitted: %v", p)
	}
}

