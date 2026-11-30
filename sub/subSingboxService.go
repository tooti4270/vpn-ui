package sub

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/service"
)

// Sing-box subscription format (inbound phase 1.5).
//
// Output shape follows the sing-box ecosystem norm (and the Rebecca
// template in templates/singbox/default.json): a full client config
// with log/dns/inbounds/outbounds/route. The generated part is the
// outbounds list: one proxy outbound per delivered entry (per host
// where hosts exist, else the legacy single endpoint), a `selector`
// tagged "proxy" wrapping them (the route final), a `urltest` group
// when there is more than one, and a `direct` outbound. Everything
// else is the minimal valid scaffolding a current sing-box loads:
// a mixed inbound on 127.0.0.1:2080, a local DNS, route final=proxy.
//
// Protocol coverage is sing-box's own outbound set intersected with
// the fork's Xray-native set: vless, vmess, trojan, shadowsocks,
// hysteria2, tuic, anytls, naive — plus Xray-native wireguard, which
// sing-box carries as an endpoint rather than an outbound (see
// buildWireguardEndpoints). Skipped (no sing-box outbound, or no safe
// mapping): hysteria v1 (sing-box dropped it), masque (the pinned
// sing-box 1.14.6 has no MASQUE / CONNECT-IP outbound at all — no
// protocol package, no outbound type; its IP tunnels are
// WireGuard-style endpoints, which a MASQUE account's credentials
// cannot drive), and every non-Xray protocol (they never reach this
// service — see getInboundsBySubId's callers: the builder returns nil
// for them). Naive rides the engine's with_naive_outbound +
// with_purego build (Cronet loaded from libcronet.so at runtime —
// see build/singbox/build.sh); its TLS block is sanitized in
// buildOutbound because Cronet rejects the generic insecure/ALPN/
// uTLS fields outright and takes the server certificate itself as
// the trust anchor instead.
// XHTTP transport is skipped per entry: sing-box has no XHTTP
// transport (Rebecca refuses it for sing-box too). Per-host
// fragment/noise/finalmask are skipped: sing-box outbounds have no
// expression for them. Mux lands as `multiplex`, ECH as tls.ech.

type SubSingboxService struct {
	inboundService service.InboundService
	SubService     *SubService
	// tplTrack: see SubClashService.tplTrack (2.7 single-host pin).
	tplTrack *hostUseTracker
}

func NewSubSingboxService(subService *SubService) *SubSingboxService {
	return &SubSingboxService{SubService: subService}
}

func (s *SubSingboxService) forResponse() *SubSingboxService {
	return &SubSingboxService{SubService: s.SubService.forResponse(), tplTrack: newHostUseTracker()}
}

// GetSingbox generates the sing-box JSON config for a subscription.
func (s *SubSingboxService) GetSingbox(subId string, host string) (string, string, error) {
	return s.GetSingboxFor(subId, host, SubURLs{})
}

// GetSingboxFor is GetSingbox with the subscription's per-format URLs for
// the client-template context (2.7).
func (s *SubSingboxService) GetSingboxFor(subId string, host string, urls SubURLs) (string, string, error) {
	s = s.forResponse()
	s.SubService.subURLs = urls
	inbounds, err := s.SubService.getInboundsBySubId(subId)
	if err != nil || len(inbounds) == 0 {
		return "", "", err
	}
	usage := newSubUsage()
	var proxies []map[string]any
	firstEmail := ""
	for _, inbound := range inbounds {
		clients, err := s.inboundService.GetClients(inbound)
		if err != nil {
			logger.Error("SubSingboxService - GetClients: Unable to get clients from inbound")
		}
		if clients == nil {
			continue
		}
		if len(inbound.Listen) > 0 && inbound.Listen[0] == '@' {
			listen, port, streamSettings, err := s.SubService.getFallbackMaster(inbound.Listen, inbound.StreamSettings)
			if err == nil {
				inbound.Listen = listen
				inbound.Port = port
				inbound.StreamSettings = streamSettings
			}
		}
		for _, client := range clients {
			if client.Enable && client.SubID == subId {
				if firstEmail == "" {
					firstEmail = client.Email
				}
				ct, accountBacked, _ := s.SubService.resolveTraffic(inbound, client.Email)
				usage.add(client.Email, ct, accountBacked)
				// Multi-node fan-out (phase 2.1): see sub/targets.go.
				// getOutbounds resolves each copy's own address, so no
				// per-target host argument is needed here.
				for _, targetInbound := range s.SubService.fanOutTargets(inbound) {
					proxies = append(proxies, s.getOutbounds(targetInbound, client, host)...)
				}
			}
		}
	}
	if len(proxies) == 0 {
		return "", "", nil
	}
	// Tags must be unique: remarks can collide across inbounds/hosts.
	seen := map[string]int{}
	tags := make([]string, 0, len(proxies))
	for _, p := range proxies {
		tag, _ := p["tag"].(string)
		if tag == "" {
			tag = "proxy"
		}
		if n, dup := seen[tag]; dup {
			seen[tag] = n + 1
			tag = fmt.Sprintf("%s-%d", tag, n+1)
			p["tag"] = tag
		} else {
			seen[tag] = 1
		}
		tags = append(tags, tag)
	}
	outbounds := make([]any, 0, len(proxies)+3)
	selector := map[string]any{
		"type": "selector", "tag": "proxy", "outbounds": append(append([]string{}, tags...), "direct"),
		"default": tags[0],
	}
	outbounds = append(outbounds, selector)
	if len(tags) > 1 {
		outbounds = append(outbounds, map[string]any{
			"type": "urltest", "tag": "auto", "outbounds": tags, "tolerance": 50,
		})
	}
	var endpoints []any
	for _, p := range proxies {
		// Endpoint entries (wireguard): the entry itself is only a
		// tag carrier for the selector lists; the real object belongs
		// in the config's "endpoints" array. Its tag is the entry's
		// FINAL (deduplicated) tag, assigned here like the detour
		// pair below so the two can never drift apart.
		if spec, ok := p["_endpointSpec"].(map[string]any); ok {
			delete(p, "_endpointSpec")
			spec["tag"] = p["tag"].(string)
			endpoints = append(endpoints, spec)
			continue
		}
		outbounds = append(outbounds, p)
		// Detour extras (shadowtls): a proxy entry may carry a
		// "_detourSpec" — the shadowtls outbound its shadowsocks
		// outbound detours through. It belongs in outbounds (sing-box
		// resolves the detour by tag) but NOT in the selector/urltest
		// tag lists built above: it is not a proxy a subscriber picks.
		// Its tag is derived from the proxy's FINAL (deduplicated) tag
		// here so the pair can never drift apart.
		if spec, ok := p["_detourSpec"].(map[string]any); ok {
			delete(p, "_detourSpec")
			stTag := p["tag"].(string) + "-shadowtls"
			spec["tag"] = stTag
			p["detour"] = stTag
			outbounds = append(outbounds, spec)
		}
	}
	outbounds = append(outbounds, map[string]any{"type": "direct", "tag": "direct"})

	config := map[string]any{
		"log": map[string]any{"level": "warn"},
		"dns": map[string]any{
			"servers": []any{map[string]any{"type": "local", "tag": "dns-local"}},
			"final":   "dns-local",
		},
		"inbounds": []any{
			map[string]any{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080},
		},
		"outbounds": outbounds,
		"route":     map[string]any{"final": "proxy", "auto_detect_interface": true},
	}
	if len(endpoints) > 0 {
		config["endpoints"] = endpoints
	}
	b, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return "", "", err
	}
	traffic := usage.result()
	header := fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d", traffic.Up, traffic.Down, traffic.Total, traffic.ExpiryTime/1000)
	builtin := string(b)
	// Client template (2.7): see GetClash — the generated outbounds are
	// supplied to the template, the shell is the admin's (or the single
	// host's); empty template or render failure serves the built-in.
	if tmpl := s.SubService.effectiveClientTemplate(service.ClientTemplateSingbox, s.tplTrack); tmpl != "" {
		ctx := s.SubService.templateContext(subId, host, firstEmail, tags[0], traffic)
		if ob, err := json.Marshal(outbounds); err == nil {
			ctx.Outbounds = string(ob)
		}
		proxyAny := make([]any, 0, len(proxies))
		for _, p := range proxies {
			proxyAny = append(proxyAny, p)
		}
		if pb, err := json.Marshal(proxyAny); err == nil {
			ctx.ProxyOutbounds = string(pb)
		}
		ctx.Entries = ctx.ProxyOutbounds
		builtin = s.SubService.renderClientTemplate(service.ClientTemplateSingbox, s.tplTrack, ctx, builtin)
	}
	return builtin, header, nil
}

func (s *SubSingboxService) getOutbounds(inbound *model.Inbound, client model.Client, host string) []map[string]any {
	// Xray-native WireGuard is not an outbound problem: sing-box
	// carries WireGuard as an ENDPOINT (the outbound form was removed
	// in 1.13), and the entry is built from the account's key material,
	// not from a stream map — the same early exit the Clash builder
	// takes for the key-carrying protocols. Hosts do not apply (there
	// is no TLS/SNI surface to override).
	if inbound.Protocol == model.WireGuard {
		return s.buildWireguardEndpoints(inbound, client)
	}
	if hosts := s.SubService.enabledHosts(inbound.Id); len(hosts) > 0 {
		out := make([]map[string]any, 0, len(hosts))
		for _, h := range hosts {
			h = s.SubService.resolveHost(h, client.Email)
			var stream map[string]any
			_ = json.Unmarshal([]byte(inbound.StreamSettings), &stream)
			if stream == nil {
				stream = map[string]any{}
			}
			delete(stream, "externalProxy")
			applyHostToStreamMap(stream, h)
			addr := s.SubService.hostAddress(h, inbound, client.Email)
			if addr == "" {
				addr = host
			}
			working := *inbound
			working.Listen = addr
			working.Port = hostPort(h, inbound)
			if ob := s.buildOutbound(&working, client, stream, hostClientSettings(h), s.SubService.genRemark(inbound, client.Email, s.SubService.hostRemark(inbound, client.Email, h))); ob != nil {
				out = append(out, ob)
				s.tplTrack.addHost(h)
			}
		}
		return out
	}
	var stream map[string]any
	_ = json.Unmarshal([]byte(inbound.StreamSettings), &stream)
	if stream == nil {
		stream = map[string]any{}
	}
	delete(stream, "externalProxy")
	working := *inbound
	if addr := s.SubService.resolveInboundAddress(inbound); addr != "" {
		working.Listen = addr
	} else if working.Listen == "" {
		working.Listen = host
	}
	if ob := s.buildOutbound(&working, client, stream, nil, s.SubService.genRemark(inbound, client.Email, "")); ob != nil {
		s.tplTrack.addHostless()
		return []map[string]any{ob}
	}
	return nil
}

// buildWireguardEndpoints emits one sing-box wireguard ENDPOINT per
// device of an Xray-native wireguard account, from the protocol
// service's structured params. Each entry rides in the proxies list
// as a {"tag", "_endpointSpec"} pair — the same side-channel the
// shadowtls detour uses — and GetSingboxFor moves the spec into the
// config's "endpoints" array under the entry's final tag, leaving
// the tag itself in the selector/urltest lists (endpoints are
// selectable like outbounds).
func (s *SubSingboxService) buildWireguardEndpoints(inbound *model.Inbound, client model.Client) []map[string]any {
	params, err := service.RenderWireguardXrayParams(inbound, client.Email, s.SubService.resolveInboundAddress(inbound))
	if err != nil {
		logger.Error("SubSingboxService - wireguard RenderWireguardXrayParams:", err)
		return nil
	}
	out := make([]map[string]any, 0, len(params))
	for _, p := range params {
		peer := map[string]any{
			"address":     p.Host,
			"port":        p.Port,
			"public_key":  p.PublicKey,
			"allowed_ips": p.AllowedIPs,
			// Matches the .conf renderer's PersistentKeepalive.
			"persistent_keepalive_interval": 25,
		}
		if p.PreSharedKey != "" {
			peer["pre_shared_key"] = p.PreSharedKey
		}
		spec := map[string]any{
			"type":        "wireguard",
			"address":     []string{p.Address},
			"private_key": p.PrivateKey,
			"peers":       []any{peer},
		}
		if p.MTU > 0 {
			spec["mtu"] = p.MTU
		}
		out = append(out, map[string]any{
			"tag":           s.SubService.genRemark(inbound, client.Email, p.Name),
			"_endpointSpec": spec,
		})
	}
	return out
}

// buildOutbound builds one sing-box outbound from a (host-shaped)
// stream map. Nil = this protocol/transport cannot be expressed.
func (s *SubSingboxService) buildOutbound(inbound *model.Inbound, client model.Client, stream map[string]any, cs *model.HostClientSettings, remark string) map[string]any {
	ob := map[string]any{"tag": remark, "server": inbound.Listen, "server_port": inbound.Port}

	var inboundSettings map[string]any
	_ = json.Unmarshal([]byte(inbound.Settings), &inboundSettings)

	switch inbound.Protocol {
	case model.Mieru:
		// Upstream sing-box has no mieru outbound at all, so there is
		// nothing to emit: the account is delivered by the raw sub's
		// mierus:// link for the official client.
		return nil
	case model.TrustTunnel:
		// Upstream sing-box has no trusttunnel outbound either (an
		// open feature request, still unimplemented), so there is
		// nothing to emit: the account is delivered by the raw sub's
		// tt:// link for the official client and by the Clash sub's
		// mihomo entry.
		return nil
	case model.MASQUE:
		// The pinned sing-box (v1.14.6) has no MASQUE outbound: no
		// protocol package and no "masque" outbound type exist in its
		// source, and its binary rejects the type at config load.
		// There is nothing truthful to emit — a WireGuard endpoint
		// cannot stand in for CONNECT-IP (different handshake,
		// different credentials) — so the account is delivered by the
		// raw sub's masque:// link and the JSON sub's Xray outbound.
		return nil
	case model.ANYTLS:
		// AnyTLS rides Xray's ordinary transport layer (handled by
		// the transport switch below) with the account password as
		// the only credential — the same shape genAnytlsLink emits.
		ob["type"] = "anytls"
		ob["password"] = client.Password
	case model.NAIVE:
		// Naive authenticates with HTTP Basic: the account's
		// username when it has one, else its email — the same rule
		// genNaiveLink (and the core's Validator) applies. An
		// inbound whose settings serve QUIC only maps to sing-box's
		// quic mode; tcp (HTTP/2) is sing-box's default. The TLS
		// block is adjusted after the generic assembly below: the
		// naive outbound (Cronet) rejects insecure/ALPN/uTLS
		// outright and trusts a self-signed server certificate only
		// when the certificate itself is pinned as a trusted root.
		// The engine side is the pinned with_naive_outbound +
		// with_purego build (see build/singbox/build.sh) — an
		// earlier CGO-less build lacked the outbound entirely and
		// FATALed on any document carrying one, which is why this
		// entry was withheld until the engine was rebuilt.
		ob["type"] = "naive"
		username := client.Username
		if username == "" {
			username = client.Email
		}
		ob["username"] = username
		ob["password"] = client.Password
		if network, _ := inboundSettings["network"].(string); strings.TrimSpace(network) == "udp" {
			ob["quic"] = true
		}
	case model.VLESS:
		ob["type"] = "vless"
		ob["uuid"] = client.ID
		network, _ := stream["network"].(string)
		if client.Flow != "" && (network == "" || network == "tcp") {
			ob["flow"] = client.Flow
		}
		if enc, _ := inboundSettings["encryption"].(string); enc != "" && enc != "none" {
			// sing-box supports only VLESS encryption "none" (Rebecca
			// refuses other values for sing-box too).
			return nil
		}
	case model.VMESS:
		ob["type"] = "vmess"
		ob["uuid"] = client.ID
		ob["alter_id"] = 0
		sec := client.Security
		if sec == "" {
			sec = "auto"
		}
		ob["security"] = sec
	case model.Trojan:
		ob["type"] = "trojan"
		ob["password"] = client.Password
	case model.Shadowsocks:
		ob["type"] = "shadowsocks"
		method, _ := inboundSettings["method"].(string)
		if method == "" {
			return nil
		}
		ob["method"] = method
		pw := client.Password
		if strings.HasPrefix(method, "2022") {
			if sp, ok := inboundSettings["password"].(string); ok && sp != "" {
				pw = sp + ":" + pw
			}
		}
		ob["password"] = pw
	case model.Hysteria, model.Hysteria2:
		if v, ok := inboundSettings["version"].(float64); ok && int(v) == 1 {
			return nil // sing-box has no hysteria v1 outbound
		}
		ob["type"] = "hysteria2"
		ob["password"] = client.Auth
		// Port hopping (1.9).
		if hop, ok := inboundHop(inbound); ok {
			ob["server_ports"] = []string{hop.colon()}
			if hop.Interval > 0 {
				ob["hop_interval"] = strconv.Itoa(hop.Interval) + "s"
			}
		}
		// Salamander/gecko obfs from the stream finalmask, as in Clash.
		// Gecko adds its packet sizes in sing-box's flat spelling.
		if fm, ok := stream["finalmask"].(map[string]any); ok {
			if udp, ok := fm["udp"].([]any); ok {
				for _, m := range udp {
					mask, _ := m.(map[string]any)
					if mask == nil {
						continue
					}
					maskType, _ := mask["type"].(string)
					if maskType != "salamander" && maskType != "gecko" {
						continue
					}
					settings, _ := mask["settings"].(map[string]any)
					if pw, ok := settings["password"].(string); ok && pw != "" {
						obfs := map[string]any{"type": maskType, "password": pw}
						if maskType == "gecko" {
							if v, ok := settings["minPacketSize"].(float64); ok && v > 0 {
								obfs["min_packet_size"] = int(v)
							}
							if v, ok := settings["maxPacketSize"].(float64); ok && v > 0 {
								obfs["max_packet_size"] = int(v)
							}
						}
						ob["obfs"] = obfs
					}
				}
			}
		}
	case model.ShadowTLS:
		// The proven client shape (sidecar battery): a shadowsocks
		// outbound carrying the client's SS password, detouring
		// through a shadowtls outbound carrying the client's OWN ST
		// password (not the inbound's handshake password — that one
		// only authenticates unknown-SNI fallback traffic). The ST
		// outbound rides along as _detourSpec; GetSingboxFor moves it
		// into outbounds under a tag derived from this entry's tag.
		var stSettings map[string]any
		_ = json.Unmarshal([]byte(inbound.Settings), &stSettings)
		method, _ := stSettings["method"].(string)
		if method == "" {
			return nil
		}
		ob["type"] = "shadowsocks"
		ob["method"] = method
		pw := client.Password
		if strings.HasPrefix(method, "2022") {
			if sp, ok := stSettings["detourPassword"].(string); ok && sp != "" {
				pw = sp + ":" + pw
			}
		}
		ob["password"] = pw
		hsServer, _ := stSettings["handshakeServer"].(string)
		ob["_detourSpec"] = map[string]any{
			"type": "shadowtls", "server": inbound.Listen, "server_port": inbound.Port,
			"version": 3, "password": client.ShadowTlsPassword,
			// The camouflage site's name is the TLS server name; the
			// handshake is verified the way the proven client did it
			// (insecure), because the ST server answers with the
			// relayed handshake of the camouflage destination.
			"tls": map[string]any{"enabled": true, "server_name": hsServer, "insecure": true},
		}
	case model.Snell:
		// sing-box's snell outbound is version 4 (the v5 SERVER
		// accepts v4 clients; version 6 is the other outbound
		// spelling). psk is the inbound's shared secret, userkey the
		// client's own — both are required by a users[] server.
		var snSettings map[string]any
		_ = json.Unmarshal([]byte(inbound.Settings), &snSettings)
		psk, _ := snSettings["psk"].(string)
		if psk == "" || client.SnellUserkey == "" {
			return nil
		}
		ob["type"] = "snell"
		ob["version"] = 4
		ob["psk"] = psk
		ob["userkey"] = client.SnellUserkey
		if mode, _ := snSettings["obfsMode"].(string); mode == "http" || mode == "tls" {
			ob["obfs_mode"] = mode
		}
	case model.TUIC:
		ob["type"] = "tuic"
		ob["uuid"] = client.ID
		ob["password"] = client.Password
		cc, _ := inboundSettings["congestionControl"].(string)
		if cc == "" {
			cc = "cubic"
		}
		ob["congestion_control"] = cc
		ob["udp_relay_mode"] = "native"
	default:
		return nil
	}

	// Transport.
	network, _ := stream["network"].(string)
	switch network {
	case "", "tcp":
		// sing-box default; a tcp HTTP header camouflage has no
		// sing-box expression and is left as plain tcp.
	case "hysteria":
		// Hysteria2 IS its own transport in sing-box: no transport
		// block. (Before fix section 1 this fell into the default
		// nil case, so a production-shaped Hy2 inbound — whose stream
		// network is "hysteria" — produced no sing-box entry at all.)
	case "tuic", "naive":
		// TUIC and Naive are their own transports too (QUIC and
		// HTTP/2-over-TLS respectively): no transport block. These
		// stream network names used to fall into the default nil
		// case, which is why a TUIC inbound — whose protocol case
		// above already existed — produced no sing-box entry at
		// all, and a naive inbound would have met the same fate.
	case "ws":
		ws, _ := stream["wsSettings"].(map[string]any)
		tr := map[string]any{"type": "ws"}
		if ws != nil {
			if p, ok := ws["path"].(string); ok && p != "" {
				tr["path"] = p
			}
			hostHdr := ""
			if v, ok := ws["host"].(string); ok && v != "" {
				hostHdr = v
			} else if headers, ok := ws["headers"].(map[string]any); ok {
				hostHdr = searchHost(headers)
			}
			if hostHdr != "" {
				tr["headers"] = map[string]any{"Host": hostHdr}
			}
		}
		ob["transport"] = tr
	case "grpc":
		grpc, _ := stream["grpcSettings"].(map[string]any)
		tr := map[string]any{"type": "grpc"}
		if grpc != nil {
			if sn, ok := grpc["serviceName"].(string); ok && sn != "" {
				tr["service_name"] = sn
			}
		}
		ob["transport"] = tr
	case "httpupgrade":
		hu, _ := stream["httpupgradeSettings"].(map[string]any)
		tr := map[string]any{"type": "httpupgrade"}
		if hu != nil {
			if p, ok := hu["path"].(string); ok && p != "" {
				tr["path"] = p
			}
			if v, ok := hu["host"].(string); ok && v != "" {
				tr["host"] = v
			}
		}
		ob["transport"] = tr
	case "quic":
		// Sidecar transport (phase 2.5): sing-box QUIC is plain QUIC
		// over the TLS block below; the TLS ALPN is forced to h3 in
		// the TLS section's quic handling (see the alpn pin after the
		// transport switch).
		ob["transport"] = map[string]any{"type": "quic"}
	case "http":
		hs, _ := stream["httpSettings"].(map[string]any)
		tr := map[string]any{"type": "http"}
		if hs != nil {
			switch hv := hs["host"].(type) {
			case []any:
				hosts := make([]string, 0, len(hv))
				for _, e := range hv {
					if s, ok := e.(string); ok && s != "" {
						hosts = append(hosts, s)
					}
				}
				if len(hosts) > 0 {
					tr["host"] = hosts
				}
			case string:
				if hv != "" {
					tr["host"] = []string{hv}
				}
			}
			if p, ok := hs["path"].(string); ok && p != "" {
				tr["path"] = p
			}
			if m, ok := hs["method"].(string); ok && m != "" {
				tr["method"] = m
			}
		}
		ob["transport"] = tr
	default:
		// xhttp and anything else: no sing-box transport.
		return nil
	}

	// TLS / REALITY.
	security, _ := stream["security"].(string)
	isHyTuic := inbound.Protocol == model.TUIC || model.IsHysteria(inbound.Protocol)
	if security == "tls" || security == "reality" || isHyTuic {
		tls := map[string]any{"enabled": true}
		if security == "reality" {
			if rs, ok := stream["realitySettings"].(map[string]any); ok {
				if sn, ok := rs["serverName"].(string); ok && sn != "" {
					tls["server_name"] = sn
				}
				if names, ok := rs["serverNames"].([]any); ok && len(names) > 0 {
					if sn, ok := names[0].(string); ok && sn != "" {
						tls["server_name"] = sn
					}
				}
				reality := map[string]any{"enabled": true}
				// The public key is resolved by realityPublicKey
				// (stored settings value, else derived from the
				// private key): sing-box refuses a reality outbound
				// with no public_key, and inbounds whose settings
				// never wrote one used to produce exactly that.
				if pk := realityPublicKey(rs); pk != "" {
					reality["public_key"] = pk
				}
				if sid, ok := rs["shortId"].(string); ok && sid != "" {
					reality["short_id"] = sid
				}
				if sids, ok := rs["shortIds"].([]any); ok && len(sids) > 0 {
					if sid, ok := sids[0].(string); ok && sid != "" {
						reality["short_id"] = sid
					}
				}
				tls["reality"] = reality
				// uTLS is not optional for a reality client (sing-box
				// errors "uTLS is required by reality client" without
				// it), so the block is emitted unconditionally, with
				// the stored fingerprint or the chrome default.
				tls["utls"] = map[string]any{"enabled": true, "fingerprint": realityFingerprint(rs)}
			}
		} else if ts, ok := stream["tlsSettings"].(map[string]any); ok {
			if sn, ok := ts["serverName"].(string); ok && sn != "" {
				tls["server_name"] = sn
			}
			if alpn, ok := ts["alpn"].([]any); ok && len(alpn) > 0 {
				list := make([]string, 0, len(alpn))
				for _, a := range alpn {
					if v, ok := a.(string); ok && v != "" {
						list = append(list, v)
					}
				}
				if len(list) > 0 {
					tls["alpn"] = list
				}
			}
			settings, _ := ts["settings"].(map[string]any)
			fp, _ := ts["fingerprint"].(string)
			if fp == "" && settings != nil {
				fp, _ = settings["fingerprint"].(string)
			}
			if fp != "" {
				tls["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
			}
			insecure, _ := ts["allowInsecure"].(bool)
			if !insecure && settings != nil {
				insecure, _ = settings["allowInsecure"].(bool)
			}
			if !insecure {
				// The panel-generated self-signed cert cannot
				// verify; the verdict is read off the certificate
				// itself (streamkeys.go), so a genuine cert is
				// never flagged.
				if selfSigned, _ := tlsSelfSigned(ts); selfSigned {
					insecure = true
				}
			}
			if insecure {
				tls["insecure"] = true
			}
			// ECH: host client settings land in tlsSettings via
			// applyHostToStreamMap; an inbound's own ECH lives under
			// settings.echConfigList. Both read here.
			echList, _ := ts["echConfigList"].(string)
			if echList == "" && settings != nil {
				echList, _ = settings["echConfigList"].(string)
			}
			if echList != "" {
				tls["ech"] = map[string]any{"enabled": true, "config": []string{echList}}
			}
		}
		if isHyTuic {
			// Hysteria2/TUIC pin ALPN when the inbound does not.
			if _, ok := tls["alpn"]; !ok && inbound.Protocol == model.TUIC {
				tls["alpn"] = []string{"h3"}
			}
		}
		if network == "quic" {
			// QUIC is HTTP/3 on the wire: the ALPN is h3 regardless of
			// what the inbound's TLS settings carry (the form's TLS
			// defaults are H2-era values that would break the handshake).
			tls["alpn"] = []string{"h3"}
		}
		if inbound.Protocol == model.NAIVE {
			// Cronet (the naive outbound) hard-rejects several
			// fields the generic assembly may have produced —
			// insecure, ALPN and uTLS are errors there, not ignored
			// extras — so they are stripped rather than emitted.
			// Trust for the panel's self-signed certificate is
			// expressed the only way Cronet accepts: the
			// certificate itself, pinned as a trusted root, with
			// the SNI set to the certificate's own name (the same
			// name the raw generator puts in the link's sni). A
			// genuine CA-issued cert needs neither: system roots
			// verify it, and no pin is emitted.
			delete(tls, "insecure")
			delete(tls, "alpn")
			delete(tls, "utls")
			delete(tls, "reality")
			if ts, ok := stream["tlsSettings"].(map[string]any); ok {
				if selfSigned, name := tlsSelfSigned(ts); selfSigned {
					if pemText := inboundCertPEM(ts); pemText != "" {
						tls["certificate"] = []string{pemText}
						if name != "" {
							tls["server_name"] = name
						}
					}
				}
			}
		}
		ob["tls"] = tls
	}

	// Mux (host client settings) → sing-box multiplex.
	if cs != nil && cs.Mux != nil && cs.Mux.Enabled {
		mux := map[string]any{"enabled": true, "protocol": "smux"}
		if cs.Mux.Concurrency > 0 {
			mux["max_connections"] = cs.Mux.Concurrency
		}
		if cs.Mux.XudpConcurrency > 0 {
			mux["max_streams"] = cs.Mux.XudpConcurrency
		}
		ob["multiplex"] = mux
	}
	return ob
}
