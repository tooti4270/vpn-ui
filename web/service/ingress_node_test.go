package service

import (
	"encoding/json"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Ingress on a node (inbound phase 2.3): the resolution is that 2.3 is
// DELIVERED as the node-side variant of 2.2 — an ingress entry assigned
// to a node renders through the SAME pipeline as a local entry
// (XrayService.appendNativeInboundConfigs, shared by GetXrayConfig and
// GetNodeXrayConfig), so its generated fallbacks ride the existing
// config push to the node, whose agent runs the same core and the same
// loopback decoy (cmd/vpn-ui-node/decoy.go). No HAProxy daemon is
// provisioned: the agent stays a single minimal binary, node.sh has no
// provisioning path for haproxy today, and the only thing HAProxy would
// add is raw-TLS peek routing to non-VLESS/Trojan backends — backends
// the terminate-mode fallbacks cannot serve, and that this panel does
// not offer as fallback targets. This test pins the claim: if a node
// render ever stops carrying the fallbacks, 2.3 is broken and this
// fails.
func TestIngressNodeRenderCarriesFallbacks(t *testing.T) {
	newInboundDB(t)
	node := seedNode(t, "ingress-node")

	entry := seedIngressInbound(t, "inbound-443", 443, model.VLESS, node.Id, realityStream())
	target := seedIngressInbound(t, "inbound-8443", 8443, model.VLESS, node.Id, `{"network":"tcp","security":"none"}`)
	// A LOCAL inbound with the same shape must not leak into the node
	// render, and a route to it must be refused (cross-host rule).
	seedIngressInbound(t, "inbound-9443", 9443, model.VLESS, 0, `{"network":"tcp","security":"none"}`)

	var svc IngressService
	if _, err := svc.SetEntry(entry.Id, true); err != nil {
		t.Fatalf("SetEntry: %v", err)
	}
	if _, err := svc.AddRoute(&model.IngressRoute{EntryInboundId: entry.Id, MatchType: "sni", Value: "a.example.com", TargetInboundId: target.Id, SortOrder: 1, Enable: true}); err != nil {
		t.Fatalf("AddRoute: %v", err)
	}

	var ns NodeService
	cfg, err := ns.GetNodeXrayConfig(node)
	if err != nil {
		t.Fatalf("GetNodeXrayConfig: %v", err)
	}
	settings := renderedSettings(t, cfg, "inbound-443")
	fbs, ok := settings["fallbacks"].([]any)
	if !ok || len(fbs) != 2 {
		t.Fatalf("node-rendered fallbacks = %v, want [sni route, decoy default]", settings["fallbacks"])
	}
	first, _ := fbs[0].(map[string]any)
	if first["name"] != "a.example.com" || first["dest"] != "127.0.0.1:8443" {
		t.Errorf("node fallback[0] = %v, want name a.example.com → 127.0.0.1:8443", first)
	}
	last, _ := fbs[1].(map[string]any)
	if last["dest"] != "127.0.0.1:18099" || len(last) != 2 {
		t.Errorf("node default fallback = %v, want only dest 127.0.0.1:18099 + xver", last)
	}
	// The target itself is in the same node render (its own listener
	// keeps working alongside the fallback delivery), and the LOCAL
	// inbound is not (the template's own "api" inbound is expected and
	// is not counted either way).
	_ = renderedSettings(t, cfg, "inbound-8443")
	for _, ic := range cfg.InboundConfigs {
		if ic.Tag == "inbound-9443" {
			raw, _ := json.Marshal(cfg.InboundConfigs)
			t.Errorf("node render leaked the local inbound: %s", raw)
		}
	}
}
