package service

import (
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// Per-target MASQUE rendering under the core switch.
//
// The hazard this pins is the e419f89 one, back in a new shape: while the
// panel server runs the previous stable core (26.4.17 — no masque
// transport), ONE masque inbound in the local render makes the core
// refuse its whole config. So the local render must leave the row out,
// a node render for a MASQUE-capable node must keep it, and the row
// itself is never touched — it renders again on the new core.

func coreCapMasqueInbound() *model.Inbound {
	return &model.Inbound{
		Id: 91, Tag: "inbound-10446", Port: 10446, Protocol: model.MASQUE, Enable: true,
		Settings:       `{"clients":[{"email":"a@b.c","password":"pw","enable":true}],"address":["10.14.0.1/24","fd14::1/64"]}`,
		StreamSettings: `{"network":"masque","security":"tls","masqueSettings":{"path":"/.well-known/masque/ip/*/*/"},"tlsSettings":{"certificates":[{"certificateFile":"/tmp/c.crt","keyFile":"/tmp/c.key"}]}}`,
	}
}

func coreCapTCPInbound() *model.Inbound {
	return &model.Inbound{
		Id: 92, Tag: "inbound-25201", Port: 25201, Protocol: model.VLESS, Enable: true,
		Settings:       `{"clients":[{"id":"3fa85f64-5717-4562-b3fc-2c963f66afa6","email":"v@b.c","enable":true}]}`,
		StreamSettings: `{"network":"tcp","security":"none"}`,
	}
}

func renderTags(t *testing.T, masqueSupported bool) []string {
	t.Helper()
	xs := &XrayService{}
	cfg := &xray.Config{}
	inbounds := []*model.Inbound{coreCapMasqueInbound(), coreCapTCPInbound()}
	if err := xs.appendNativeInboundConfigsWithCaps(cfg, inbounds, map[string]bool{}, masqueSupported); err != nil {
		t.Fatalf("appendNativeInboundConfigsWithCaps: %v", err)
	}
	tags := make([]string, 0, len(cfg.InboundConfigs))
	for _, ic := range cfg.InboundConfigs {
		tags = append(tags, ic.Tag)
	}
	return tags
}

func TestMasqueRenderFollowsTargetCapability(t *testing.T) {
	// A MASQUE-capable target (the new core locally, a current node)
	// renders the masque row beside its neighbour.
	if tags := renderTags(t, true); len(tags) != 2 {
		t.Fatalf("capable target rendered %v, want the masque row and its neighbour", tags)
	}
	// A target on the previous stable core renders ONLY the neighbour:
	// the masque row is left out rather than poisoning the whole config.
	tags := renderTags(t, false)
	if len(tags) != 1 || tags[0] != "inbound-25201" {
		t.Fatalf("legacy-core target rendered %v, want only the vless neighbour (inbound-25201)", tags)
	}
}

// The local wrapper must follow the DETECTED local core: with the old
// core recorded at startup, the same render the panel boots with drops
// the masque row.
func TestLocalRenderFollowsDetectedCore(t *testing.T) {
	xray.SetLocalCoreVersion("26.4.17")
	defer xray.SetLocalCoreVersion("26.11.9")

	xs := &XrayService{}
	cfg := &xray.Config{}
	inbounds := []*model.Inbound{coreCapMasqueInbound(), coreCapTCPInbound()}
	if err := xs.appendNativeInboundConfigs(cfg, inbounds, map[string]bool{}); err != nil {
		t.Fatalf("appendNativeInboundConfigs: %v", err)
	}
	if len(cfg.InboundConfigs) != 1 || cfg.InboundConfigs[0].Tag != "inbound-25201" {
		t.Fatalf("local render on the old core produced %d inbounds, want only the vless neighbour", len(cfg.InboundConfigs))
	}
	if LocalMasqueSupported() {
		t.Error("LocalMasqueSupported = true with a detected 26.4.17 core")
	}
}

// Node capability is versioned on the agent release, like the
// section-3 engine gate: 1.2.0 is the line whose node.sh installs the
// MASQUE core.
func TestNodeMasqueSupported(t *testing.T) {
	if nodeMasqueSupported(nil) {
		t.Error("nil node must not claim MASQUE support")
	}
	if nodeMasqueSupported(&model.Node{Version: ""}) {
		t.Error("a node that never checked in must not claim MASQUE support")
	}
	if nodeMasqueSupported(&model.Node{Version: "1.1.0"}) {
		t.Error("agent 1.1.0 predates the MASQUE core and must not claim support")
	}
	if !nodeMasqueSupported(&model.Node{Version: "1.2.0"}) {
		t.Error("agent 1.2.0 installs the 26.11.9 core and must claim support")
	}
	if !nodeMasqueSupported(&model.Node{Version: "1.3.1"}) {
		t.Error("a newer agent must claim support")
	}
}
