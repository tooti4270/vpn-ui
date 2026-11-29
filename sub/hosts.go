package sub

import (
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Host delivery (inbound phase 1.1).
//
// When an inbound has at least one ENABLED InboundHost, every delivery
// format generates one entry PER HOST, in SortOrder: each host overrides
// the advertised address/port and, as far as the format can express them,
// SNI, host header, path, security, ALPN, fingerprint, allowInsecure and
// the certificate pin. Hosts take precedence over External Proxy: an
// inbound with enabled hosts ignores its External Proxy entries entirely
// (per-client ExternalProxy on credential protocols keeps its own tiers
// only on host-less inbounds, exactly as before). With NO enabled hosts
// nothing in this file is consulted and delivery is byte-identical to the
// pre-host behaviour — the regression tests in hosts_test.go pin that.
//
// HOOKS (do not move this layer):
//   - Item 1.2 (remark/address templates + `*` salt): DONE — host.Remark
//     and host.Address are expanded inside hostAddress / hostRemark
//     (see host_template.go for the token list).
//   - Item 1.3 (address/SNI pools + rotation): DONE — delivery loops
//     resolve each host through resolveHost (host_rotation.go) before
//     any format reads it, so every format rotates together.
//   - Item 1.4 (per-host client settings): host.ClientSettings (JSON,
//     stored empty by 1.1) is applied in applyHostToStreamMap (JSON sub)
//     and in the Clash stream shaping, next to the overrides below.
//   - Item 1.6 (CDN fronts): DONE — hosts with Kind="front" are ordinary
//     rows in the same table; enabledHosts returns them too, in SortOrder
//     alongside standard hosts. No format-specific shaping proved
//     necessary: a front's Address/SNI/HostHeader overrides ARE the front
//     semantics, and the 1.2 `*` wildcard expands a front address per
//     user exactly like a standard host's (pinned in host_front_test.go).

// enabledHosts loads an inbound's enabled hosts in delivery order. A
// missing DB (unit constructions) or a query error reads as "no hosts",
// which is the safe direction: delivery falls back to the legacy path.
func (s *SubService) enabledHosts(inboundId int) []*model.InboundHost {
	db := database.GetDB()
	if db == nil || inboundId <= 0 {
		return nil
	}
	var hosts []*model.InboundHost
	if err := db.Model(model.InboundHost{}).
		Where("inbound_id = ? AND enable = ?", inboundId, true).
		Order("sort_order ASC, id ASC").Find(&hosts).Error; err != nil {
		return nil
	}
	return hosts
}

// hostPort is the port a host advertises: its own, or the inbound's when
// the host leaves it 0 ("inherit").
func hostPort(h *model.InboundHost, inbound *model.Inbound) int {
	if h != nil && h.Port > 0 {
		return h.Port
	}
	return inbound.Port
}

// hostAddress is the address a host advertises: its own, or the inbound's
// resolved default address when blank. The host's own address is a
// template (phase 1.2): {TOKEN}s and the "*" salt wildcard are expanded
// for this client here, at the one read point every format shares. The
// inbound fallback is NOT expanded — it is the panel's own address, not
// operator template text.
func (s *SubService) hostAddress(h *model.InboundHost, inbound *model.Inbound, email string) string {
	if h != nil && strings.TrimSpace(h.Address) != "" {
		return s.expandForClient(inbound, email, strings.TrimSpace(h.Address))
	}
	return s.resolveInboundAddress(inbound)
}

// hostRemark expands a host's Remark template for one client (phase
// 1.2), at the genRemark call sites: genRemark then composes the
// expanded host remark with the inbound remark and email as before.
func (s *SubService) hostRemark(inbound *model.Inbound, email string, h *model.InboundHost) string {
	if h == nil {
		return ""
	}
	return s.expandForClient(inbound, email, h.Remark)
}

// hostSecurity resolves a host's security override onto the inbound's:
// "" / "inherit" keeps the inbound's, "tls"/"none" replace it.
func hostSecurity(h *model.InboundHost, inboundSecurity string) string {
	if h == nil {
		return inboundSecurity
	}
	switch strings.ToLower(strings.TrimSpace(h.Security)) {
	case "tls", "none":
		return strings.ToLower(strings.TrimSpace(h.Security))
	}
	return inboundSecurity
}

// applyHostParams folds a host's overrides into a share-link query-param
// map (vless/trojan/ss/anytls/tuic/naive style). The map is MUTATED; callers
// pass a per-host clone. Only keys the host actually sets are touched, so
// an all-empty host changes nothing but address/port/remark.
func applyHostParams(params map[string]string, h *model.InboundHost, inboundSecurity string) {
	if h == nil {
		return
	}
	sec := hostSecurity(h, inboundSecurity)
	if sec != inboundSecurity {
		params["security"] = sec
		if sec == "none" {
			// A plaintext endpoint must not carry TLS/REALITY dressing:
			// clients that honour sni/pbk against a "none" security either
			// fail or silently ignore them, and the browser generator
			// strips the same keys for forceTls=none entries.
			for _, k := range []string{"sni", "alpn", "fp", "ech", "pbk", "sid", "pqv", "spx"} {
				delete(params, k)
			}
		}
		if sec == "tls" && inboundSecurity == "reality" {
			for _, k := range []string{"pbk", "sid", "pqv", "spx"} {
				delete(params, k)
			}
		}
	}
	if sec == "none" {
		return
	}
	if h.SNI != "" {
		params["sni"] = h.SNI
	}
	if h.ALPN != "" {
		params["alpn"] = h.ALPN
	}
	if h.Fingerprint != "" {
		params["fp"] = h.Fingerprint
	}
	if h.Path != "" {
		params["path"] = h.Path
	}
	if h.HostHeader != "" {
		params["host"] = h.HostHeader
	}
	if h.AllowInsecure {
		params["allowInsecure"] = "1"
	}
	if h.PinnedCert != "" {
		params["pinnedPeerCertSha256"] = h.PinnedCert
	}
	applyHostClientSettingsParams(params, hostClientSettings(h))
}

// applyHostObj is applyHostParams for the VMess JSON object form.
func applyHostObj(obj map[string]any, h *model.InboundHost, inboundSecurity string) {
	if h == nil {
		return
	}
	sec := hostSecurity(h, inboundSecurity)
	if sec != inboundSecurity {
		obj["tls"] = sec
		if sec == "none" {
			for _, k := range []string{"sni", "alpn", "fp", "ech"} {
				delete(obj, k)
			}
		}
	}
	if sec == "none" {
		return
	}
	if h.SNI != "" {
		obj["sni"] = h.SNI
	}
	if h.ALPN != "" {
		obj["alpn"] = h.ALPN
	}
	if h.Fingerprint != "" {
		obj["fp"] = h.Fingerprint
	}
	if h.Path != "" {
		obj["path"] = h.Path
	}
	if h.HostHeader != "" {
		obj["host"] = h.HostHeader
	}
	if h.AllowInsecure {
		obj["allowInsecure"] = true
	}
	if h.PinnedCert != "" {
		obj["pinnedPeerCertSha256"] = h.PinnedCert
	}
	applyHostClientSettingsObj(obj, hostClientSettings(h))
}

// applyHostToStreamMap folds a host's overrides into a raw streamSettings
// map (the JSON and Clash subs shape their outbounds from one). The map is
// MUTATED; callers pass a per-host clone. Transport path/host are written
// into whichever transport settings object the inbound actually carries.
func applyHostToStreamMap(stream map[string]any, h *model.InboundHost) {
	if h == nil || stream == nil {
		return
	}
	inboundSecurity, _ := stream["security"].(string)
	sec := hostSecurity(h, inboundSecurity)
	if sec != inboundSecurity {
		stream["security"] = sec
		if sec == "none" {
			delete(stream, "tlsSettings")
			delete(stream, "realitySettings")
		}
		if sec == "tls" && inboundSecurity != "tls" {
			if _, ok := stream["tlsSettings"].(map[string]any); !ok {
				stream["tlsSettings"] = map[string]any{}
			}
			delete(stream, "realitySettings")
		}
	}
	if sec != "none" {
		if tls, ok := stream["tlsSettings"].(map[string]any); ok {
			if h.SNI != "" {
				tls["serverName"] = h.SNI
			}
			if h.ALPN != "" {
				parts := strings.Split(h.ALPN, ",")
				alpn := make([]any, 0, len(parts))
				for _, p := range parts {
					if p = strings.TrimSpace(p); p != "" {
						alpn = append(alpn, p)
					}
				}
				if len(alpn) > 0 {
					tls["alpn"] = alpn
				}
			}
			if h.Fingerprint != "" || h.AllowInsecure || h.PinnedCert != "" {
				settings, _ := tls["settings"].(map[string]any)
				if settings == nil {
					settings = map[string]any{}
					tls["settings"] = settings
				}
				// Both shapes: the server-side settings sub-map, and the
				// pruned client shape streamData produces (top-level keys),
				// which is what the JSON/Clash outbounds actually carry.
				if h.Fingerprint != "" {
					settings["fingerprint"] = h.Fingerprint
					tls["fingerprint"] = h.Fingerprint
				}
				if h.AllowInsecure {
					settings["allowInsecure"] = true
					tls["allowInsecure"] = true
				}
				if h.PinnedCert != "" {
					settings["pinnedPeerCertSha256"] = h.PinnedCert
					tls["pinnedPeerCertSha256"] = h.PinnedCert
				}
			}
		} else if sec == "reality" {
			// REALITY has no per-host form (see model.InboundHost), but a
			// host SNI can still pick the presented server name.
			if h.SNI != "" {
				if reality, ok := stream["realitySettings"].(map[string]any); ok {
					reality["serverNames"] = []any{h.SNI}
				}
			}
		}
	}
	// Transport-level path / host header.
	for _, key := range []string{"wsSettings", "httpupgradeSettings", "xhttpSettings"} {
		if ts, ok := stream[key].(map[string]any); ok {
			if h.Path != "" {
				ts["path"] = h.Path
			}
			if h.HostHeader != "" {
				ts["host"] = h.HostHeader
			}
		}
	}
	if grpc, ok := stream["grpcSettings"].(map[string]any); ok && h.HostHeader != "" {
		grpc["authority"] = h.HostHeader
	}
	applyHostClientSettingsToStreamMap(stream, hostClientSettings(h))
}
