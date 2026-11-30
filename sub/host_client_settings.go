package sub

import (
	"encoding/json"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
)

// Per-host client settings application (inbound phase 1.4).
//
// The resolved host's ClientSettings (see
// database/model/host_client_settings.go for the schema) are folded
// into each format at the same points the host's delivery overrides
// are:
//
//   - Stream map (JSON sub, Clash shaping, sing-box): ECH and the
//     finalmask override land in applyHostToStreamMap (hosts.go),
//     next to SNI/ALPN/fingerprint, because all three formats shape
//     their TLS/transport from that map.
//   - Xray JSON sub: mux is an OUTBOUND field, and fragment/noise are
//     freedom-outbound settings, so they are applied in
//     SubJsonService.getConfig's host loop (applyHostMuxToOutbound /
//     hostDialerOutbounds below), mirroring how the panel-global
//     subJsonMux / subJsonFragment / subJsonNoises are applied there.
//   - Raw links: only what link params express — `ech` (the fork's
//     existing ECH link param) and `fm` (the existing finalmask
//     compact param). Mux, fragment and noise have NO share-link
//     params in this fork, so links skip them (documented, not faked).
//   - Clash/mihomo: mux → `smux`, ECH → `ech-opts`. Fragment, noise
//     and finalmask have no mihomo proxy expression (mihomo reads
//     fragment/noise nowhere, and its only finalmask-adjacent field,
//     hysteria's salamander obfs, keeps coming from the inbound's own
//     finalmask as before), so Clash skips them.
//   - sing-box: mux → `multiplex`, ECH → tls.ech (see
//     subSingboxService.go). Fragment/noise/finalmask have no sing-box
//     outbound expression and are skipped there too.

// hostClientSettings parses a host's ClientSettings. A stored blob was
// validated on write (InboundHostService), so a parse failure here
// reads as "no settings" — delivery must never fail over it.
func hostClientSettings(h *model.InboundHost) *model.HostClientSettings {
	if h == nil || h.ClientSettings == "" {
		return nil
	}
	cs, err := model.ParseHostClientSettings(h.ClientSettings)
	if err != nil {
		return nil
	}
	return cs
}

// applyHostClientSettingsToStreamMap folds ECH + finalmask into a
// stream map. Called from applyHostToStreamMap.
func applyHostClientSettingsToStreamMap(stream map[string]any, cs *model.HostClientSettings) {
	if cs == nil || stream == nil {
		return
	}
	if fm := cs.FinalMaskMap(); fm != nil {
		stream["finalmask"] = fm
	}
	if cs.ECH != nil && cs.ECH.Enabled && cs.ECH.ConfigList != "" {
		if tls, ok := stream["tlsSettings"].(map[string]any); ok {
			// Both shapes, like fingerprint in applyHostToStreamMap:
			// the server-side settings sub-map the raw stream carries,
			// and the pruned client shape streamData produces.
			settings, _ := tls["settings"].(map[string]any)
			if settings == nil {
				settings = map[string]any{}
				tls["settings"] = settings
			}
			settings["echConfigList"] = cs.ECH.ConfigList
			tls["echConfigList"] = cs.ECH.ConfigList
			if cs.ECH.QueryServerName != "" {
				settings["echQueryServerName"] = cs.ECH.QueryServerName
				tls["echQueryServerName"] = cs.ECH.QueryServerName
			}
		}
	}
}

// applyHostClientSettingsParams folds what share-link params express
// (ECH, finalmask) into a link param map. Called from applyHostParams.
func applyHostClientSettingsParams(params map[string]string, cs *model.HostClientSettings) {
	if cs == nil {
		return
	}
	if cs.ECH != nil && cs.ECH.Enabled && cs.ECH.ConfigList != "" {
		params["ech"] = cs.ECH.ConfigList
	}
	if fm := cs.FinalMaskMap(); fm != nil {
		applyFinalMaskParams(fm, params)
	}
}

// applyHostClientSettingsObj is the VMess-object form of the above.
func applyHostClientSettingsObj(obj map[string]any, cs *model.HostClientSettings) {
	if cs == nil {
		return
	}
	if cs.ECH != nil && cs.ECH.Enabled && cs.ECH.ConfigList != "" {
		obj["ech"] = cs.ECH.ConfigList
	}
	if fm := cs.FinalMaskMap(); fm != nil {
		applyFinalMaskObj(fm, obj)
	}
}

// applyHostMuxToOutbound rewrites the `mux` field of a generated Xray
// outbound: the host's mux replaces the panel-global one; a host
// without mux settings keeps whatever the generator already put there.
func applyHostMuxToOutbound(raw json_util.RawMessage, cs *model.HostClientSettings) json_util.RawMessage {
	mux := cs.MuxRaw()
	if mux == nil {
		return raw
	}
	var ob map[string]any
	if err := json.Unmarshal(raw, &ob); err != nil {
		return raw
	}
	ob["mux"] = json.RawMessage(mux)
	out, err := json.MarshalIndent(ob, "", "  ")
	if err != nil {
		return raw
	}
	return out
}

// hostDialerOutbound builds the freedom "direct_out" outbound carrying
// a host's fragment/noise, mirroring NewSubJsonService's panel-global
// construction. Nil when the host sets neither.
func hostDialerOutbound(cs *model.HostClientSettings) json_util.RawMessage {
	frag := cs.FragmentRaw()
	noises := cs.NoisesRaw()
	if frag == nil && noises == nil {
		return nil
	}
	settings := map[string]any{
		"domainStrategy": "UseIP",
		"redirect":       "",
	}
	if frag != nil {
		settings["fragment"] = json.RawMessage(frag)
	}
	if noises != nil {
		settings["noises"] = json.RawMessage(noises)
	}
	ob := map[string]any{
		"protocol": "freedom",
		"settings": settings,
		"tag":      "direct_out",
	}
	b, _ := json.MarshalIndent(ob, "", "  ")
	return b
}

// applyHostClientSettingsToClash folds what mihomo expresses into a
// Clash proxy map: mux → smux, ECH → ech-opts. Fragment/noise/
// finalmask are skipped for Clash (see the file comment).
func applyHostClientSettingsToClash(proxy map[string]any, cs *model.HostClientSettings) {
	if cs == nil || proxy == nil {
		return
	}
	// smux exists only on the stream-carrying proxy types; hysteria,
	// tuic and anytls proxies declare no smux key in mihomo.
	switch proxy["type"] {
	case "vmess", "vless", "trojan", "ss":
	default:
		return
	}
	if cs.Mux != nil && cs.Mux.Enabled {
		smux := map[string]any{"enabled": true, "protocol": "smux"}
		if cs.Mux.Concurrency > 0 {
			smux["max-connections"] = cs.Mux.Concurrency
		}
		if cs.Mux.XudpConcurrency > 0 {
			smux["max-streams"] = cs.Mux.XudpConcurrency
		}
		proxy["smux"] = smux
	}
	if cs.ECH != nil && cs.ECH.Enabled && cs.ECH.ConfigList != "" {
		proxy["ech-opts"] = map[string]any{"enable": true, "config": cs.ECH.ConfigList}
	}
}
