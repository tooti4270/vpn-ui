package service

import (
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// Per-target core capabilities (core switch, the `vpn-ui` menu's
// "Switch Xray Core" item).
//
// The panel ships two cores and the operator can put the panel server
// back on the previous stable one (26.4.17) from the terminal menu.
// That core has no masque transport (MASQUE arrived upstream in
// v26.9.30), and one masque inbound in its config makes it refuse the
// WHOLE config — so while it is active, the LOCAL render leaves masque
// inbounds out (they stay in the database and resume on the new core).
//
// Capability is PER TARGET, never global: the local target answers from
// the local core's version, detected from the binary itself at startup
// (xray.SetLocalCoreVersion — no setting, no flag), and each node
// answers from its own core, which the local switch does not touch.

// LocalMasqueSupported reports whether the panel server's ACTIVE core
// carries the masque transport, from the version detected at startup.
// It is also what the panel UI consults for the "MASQUE is paused"
// notice on the inbound form.
func LocalMasqueSupported() bool {
	return xray.LocalCoreSupportsMasque()
}

// LocalCoreVersion returns the local core's detected version (""
// before detection or when detection failed).
func LocalCoreVersion() string {
	return xray.LocalCoreVersion()
}

// nodeMasqueSupported reports whether a node's core carries the masque
// transport. The panel cannot interrogate a node's core binary
// directly, so — exactly like the section-3 auxiliary-engine gate
// (checkNodeAuxCapability) — the capability is versioned on the agent
// release: agent 1.2.0 is the release line whose node.sh installs the
// current (26.11.9) core beside it. A node still running the old core
// under a new agent is the one gap in that inference, and it fails
// safe: the agent refuses a config its core rejects at apply time and
// keeps serving its last good one.
func nodeMasqueSupported(node *model.Node) bool {
	if node == nil {
		return false
	}
	return agentVersionAtLeast(node.Version, minAuxAgentVersion)
}
