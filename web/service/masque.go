package service

import (
	"strings"
)

// MASQUE (CONNECT-IP, RFC 9484) inbounds — inbound phase 2.4, re-offered
// in fix section 4.
//
// HISTORY, in order:
//
//   - Phase 2.4 shipped MASQUE on the claim that it is native to STOCK
//     Xray (true: upstream first shipped it in v26.9.30) and "proven
//     against the bundled binary (Xray 26.11.9)". That proof was run
//     against a newer STOCK xray binary, NOT against the core this
//     panel actually bundled and deployed.
//   - The then-bundled core was the Sir-MmD patched fork, pin
//     bacaa47268398bbeeddc9c3c88e1ee143101da21, whose upstream base is
//     v26.4.17 — it reported itself as Xray 26.4.17 and had no masque
//     transport. Run against the panel's own rendered masque config,
//     verbatim:
//
//	Failed to start: main: failed to load config files: [/tmp/mq-rendered.json] > infra/conf: failed to build inbound config with tag inbound-10446 > infra/conf: Config: unknown transport protocol: masque
//
//   - MASQUE was therefore gated off (form pickers excluded it,
//     create/update rejected it, subscriptions excluded it, and the
//     Xray render skipped stored rows — that skip was load-bearing,
//     because rendering one masque row would have refused the WHOLE
//     core config and taken every inbound down at the next restart).
//     A pin bump was impossible: the fork's single branch head IS
//     bacaa47, and its README states the v26.4.17 base is pinned on
//     purpose (last upstream with the legacy `reverse` config).
//
// RESOLUTION (fix section 4): the bundled core is now UPSTREAM
// v26.11.9 plus the local patch set in build/core/vpn-ui-core.patch —
// the fork's whole delta (AnyTLS, TUIC, Naive, the Shadowsocks per-user
// cipher fallback, the speed/IP limiter) re-based onto v26.11.9, with
// the two upstream removals this panel depends on reversed
// (common/singbridge restored; the legacy `reverse` removal marker
// dropped — app/reverse itself was never removed upstream). The full
// inventory, the A/B config-probe matrix and the re-base procedure are
// recorded in build/core/PORTING.md. MASQUE acceptance was re-proven
// against the BUNDLED binary (the ported build), and a real MASQUE
// client connection was driven through a panel-created inbound before
// the gates came off. All gates are now removed: the pickers offer
// masque, create/update validate through validateMasqueSettings,
// subscriptions deliver it, and the render bridge below serves stored
// rows like every other protocol.
//
// The original 2.4 shape notes follow, unchanged.
//
// The shape mismatch the bridge below exists for: the panel stores clients
// in its own shape (email + password + the account fields), because every
// panel system — accounts, memberships, traffic by email, the Clients page —
// keys on that shape. The core's masque server reads a different one:
//
//	settings: {
//	  "clients": [{ "email": <username>, "pass": <password>, "level": 0 }],
//	  "address": ["10.14.0.1/24", "fd14::1/64"],   // tunnel address pool
//	  "mtu": 1280                                   // optional
//	}
//
// Two of those differences are load-bearing, not cosmetic:
//
//   - The credential key is `pass`, not `password`. Handing the core the
//     stored blob verbatim builds an inbound whose every user has an empty
//     password: the core's own error names it exactly ("MASQUE: \"pass\" of
//     <email> is empty", reproduced against the binary while scoping this).
//   - The core's `email` is not a label, it is the LOGIN NAME: the client
//     sends it as the HTTP Basic user (masqueSettings.user) and the server
//     matches it case-insensitively against this field. It doubles as the
//     stats key, which is what makes per-account traffic accounting work
//     here with no extra machinery — the core reports user>>>email>>>
//     traffic counters exactly as it does for vmess.
//
// So the DB keeps the panel shape and the generated config is REWRITTEN on
// the way to Xray, the same bridge the Xray-native wireguard inbound uses
// (applyWireguardClients). Nothing else in the panel learns a second shape.
//
// The transport is likewise fixed by the protocol: streamSettings.network
// is "masque", security is "tls" (REALITY cannot carry MASQUE and there is
// no cleartext mode — the core refuses both at startup), and the two sides
// must agree on masqueSettings.path, for which the core answers 404 on any
// other path. normalizeMasqueStream (called from the same render) folds a
// stored stream onto that shape, so an inbound written through the API with
// a sloppy stream still renders the only configuration the core accepts.

const (
	// MasqueDefaultPath is the RFC 9484 well-known CONNECT-IP path with the
	// {target}/{ipproto} template variables already filled as `*`, which is
	// the form the core normalises every accepted template to.
	MasqueDefaultPath = "/.well-known/masque/ip/*/*/"
)

// masqueDefaultAddressPool is the tunnel address pool a fresh inbound
// leases client addresses from: the server keeps the .1 / ::1 address of
// each prefix and hands the rest out per tunnel. Chosen off the ranges the
// panel's other tunnel protocols use, so a host running several of them
// does not route two protocols into the same subnet.
var masqueDefaultAddressPool = []any{"10.14.0.1/24", "fd14::1/64"}

// applyMasqueClients rewrites a masque inbound's stored settings into the
// core's shape, in place: panel clients become core users, and the pool /
// MTU are normalised. enabledFor decides per client whether it is rendered
// at all (panel-wide depletion state plus the entry's own enable flag) —
// the caller in appendNativeInboundConfigs passes the same closure shape
// applyWireguardClients receives, so a depleted or disabled account is left
// out of the core config here exactly as it is for every sibling protocol.
func applyMasqueClients(settings map[string]any, enabledFor func(email string, entryEnabled bool) bool) {
	clients, _ := settings["clients"].([]any)
	users := make([]any, 0, len(clients))
	for _, item := range clients {
		c, ok := item.(map[string]any)
		if !ok {
			continue
		}
		email, _ := c["email"].(string)
		entryEnabled := true
		if v, ok := c["enable"].(bool); ok {
			entryEnabled = v
		}
		if enabledFor != nil && !enabledFor(email, entryEnabled) {
			continue
		}
		password, _ := c["password"].(string)
		users = append(users, map[string]any{
			"email": email,
			"pass":  password,
			"level": 0,
		})
	}
	settings["clients"] = users

	// The pool is REQUIRED by the core ("MASQUE: \"address\" is not set" is
	// a startup refusal, and one refused inbound refuses the whole config),
	// so an inbound stored without one — an API create that relied on the
	// defaults table, an import — renders with the default pool rather than
	// taking every other inbound on the box down with it.
	pool, _ := settings["address"].([]any)
	if len(pool) == 0 {
		settings["address"] = masqueDefaultAddressPool
	}

	// MTU is optional and 0 is the stored spelling of "core default" (the
	// form's number box leaves 0 behind when cleared). The core reads an
	// explicit 0 as 1280 too, but emitting the key only when it means
	// something keeps the generated config the same shape the core's own
	// documentation shows.
	if mtu, ok := settings["mtu"].(float64); !ok || mtu == 0 {
		delete(settings, "mtu")
	}
}

// normalizeMasqueStream folds a masque inbound's stored streamSettings onto
// the only shape the core accepts: network "masque", security "tls", and a
// masqueSettings.path (the default when the stored one is absent or blank).
// The TLS block itself (certificates, ALPN, server name) is the operator's
// and passes through untouched: ALPN is what selects HTTP/3, HTTP/2, or
// both on the listener, and that is a real choice, not a fixed shape.
func normalizeMasqueStream(stream map[string]any) {
	stream["network"] = "masque"
	stream["security"] = "tls"
	masque, _ := stream["masqueSettings"].(map[string]any)
	if masque == nil {
		masque = map[string]any{}
	}
	if path, _ := masque["path"].(string); strings.TrimSpace(path) == "" {
		masque["path"] = MasqueDefaultPath
	}
	stream["masqueSettings"] = masque
}
