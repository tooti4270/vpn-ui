package sub

import (
	"fmt"
	"strings"

	"github.com/goccy/go-json"
	yaml "github.com/goccy/go-yaml"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/service"
)

type SubClashService struct {
	inboundService service.InboundService
	wgcService     service.WgcService
	awgService     service.AwgService
	SubService     *SubService
	// tplTrack records which hosts produced this document's proxies, for
	// the single-host template pin (2.7, see sub/client_template.go). Set
	// on the per-response copy by GetClash; nil on unit constructions.
	tplTrack *hostUseTracker
}

type ClashConfig struct {
	Proxies     []map[string]any `yaml:"proxies"`
	ProxyGroups []map[string]any `yaml:"proxy-groups"`
	Rules       []string         `yaml:"rules"`
}

func NewSubClashService(subService *SubService) *SubClashService {
	return &SubClashService{SubService: subService}
}

// forResponse mirrors SubService.forResponse: one SubClashService is built at
// start-up and shared across requests, so the per-response scope lives on a copy.
// It matters more here than anywhere else, because Clash proxies are keyed by name
// and a duplicate name is not a second server, it is a replacement.
// Its own service fields are rebuilt as zero values for the same reason as in
// SubService.forResponse: nothing assigns them, and two of them carry a mutex.
func (s *SubClashService) forResponse() *SubClashService {
	return &SubClashService{SubService: s.SubService.forResponse(), tplTrack: newHostUseTracker()}
}

func (s *SubClashService) GetClash(subId string, host string) (string, string, error) {
	return s.GetClashFor(subId, host, SubURLs{})
}

// GetClashFor is GetClash with the subscription's per-format URLs, which
// the controller owns and the client-template context exposes (2.7).
func (s *SubClashService) GetClashFor(subId string, host string, urls SubURLs) (string, string, error) {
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
			logger.Error("SubClashService - GetClients: Unable to get clients from inbound")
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
				for _, targetInbound := range s.SubService.fanOutTargets(inbound) {
					proxies = append(proxies, s.getProxies(targetInbound, client, s.SubService.targetRequestHost(targetInbound, host))...)
				}
			}
		}
	}

	if len(proxies) == 0 {
		return "", "", nil
	}

	// Folded per identity: see subUsage. Summing the per-inbound rows reported an
	// account served on several inbounds as unlimited and never expiring.
	traffic := usage.result()

	proxyNames := make([]string, 0, len(proxies)+1)
	for _, proxy := range proxies {
		if name, ok := proxy["name"].(string); ok && name != "" {
			proxyNames = append(proxyNames, name)
		}
	}
	proxyNames = append(proxyNames, "DIRECT")

	config := ClashConfig{
		Proxies: proxies,
		ProxyGroups: []map[string]any{{
			"name":    "PROXY",
			"type":    "select",
			"proxies": proxyNames,
		}},
		Rules: []string{"MATCH,PROXY"},
	}

	finalYAML, err := yaml.Marshal(config)
	if err != nil {
		return "", "", err
	}

	header := fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d", traffic.Up, traffic.Down, traffic.Total, traffic.ExpiryTime/1000)
	builtin := string(finalYAML)
	// Client template (2.7): wraps the generated proxies in the admin's
	// (or the single host's) shell; empty template or any render failure
	// serves the built-in document above, byte-identical.
	if tmpl := s.SubService.effectiveClientTemplate(service.ClientTemplateClash, s.tplTrack); tmpl != "" {
		ctx := s.SubService.templateContext(subId, host, firstEmail, proxyNames[0], traffic)
		if b, err := yaml.Marshal(proxies); err == nil {
			ctx.Proxies = strings.TrimRight(string(b), "\n")
		}
		if b, err := yaml.Marshal(config.ProxyGroups); err == nil {
			ctx.ProxyGroups = strings.TrimRight(string(b), "\n")
		}
		if b, err := yaml.Marshal(config.Rules); err == nil {
			ctx.Rules = strings.TrimRight(string(b), "\n")
		}
		ctx.ProxyNames = proxyNames
		ctx.Entries = ctx.Proxies
		builtin = s.SubService.renderClientTemplate(service.ClientTemplateClash, s.tplTrack, ctx, builtin)
	}
	return builtin, header, nil
}

func (s *SubClashService) getProxies(inbound *model.Inbound, client model.Client, host string) []map[string]any {
	// wg-c/awg and Xray-native wireguard carry key material and emit one proxy per
	// device x endpoint, not the stream/externalProxy shape the rest of the
	// protocols use.
	switch inbound.Protocol {
	case model.WGC:
		s.tplTrack.addHostless()
		return s.buildWireguardProxies(inbound, client, host, false)
	case model.AWG:
		s.tplTrack.addHostless()
		return s.buildWireguardProxies(inbound, client, host, true)
	case model.WireGuard:
		s.tplTrack.addHostless()
		return s.buildWireguardProxies(inbound, client, host, false)
	}
	// Hosts (1.1) take precedence over External Proxy: one proxy per
	// enabled host. The overrides are folded into the RAW stream first and
	// the working inbound's StreamSettings replaced with the result, so
	// the builders that re-read it (hysteria/anytls/tuic) see the host's
	// stream too, not just the ones that take the stream argument.
	if hosts := s.SubService.enabledHosts(inbound.Id); len(hosts) > 0 {
		proxies := make([]map[string]any, 0, len(hosts))
		for _, h := range hosts {
			h = s.SubService.resolveHost(h, client.Email)
			var rawStream map[string]any
			_ = json.Unmarshal([]byte(inbound.StreamSettings), &rawStream)
			if rawStream == nil {
				rawStream = map[string]any{}
			}
			delete(rawStream, "externalProxy")
			applyHostToStreamMap(rawStream, h)
			workingInbound := *inbound
			workingInbound.Listen = s.SubService.hostAddress(h, inbound, client.Email)
			if workingInbound.Listen == "" {
				workingInbound.Listen = host
			}
			workingInbound.Port = hostPort(h, inbound)
			if b, err := json.Marshal(rawStream); err == nil {
				workingInbound.StreamSettings = string(b)
			}
			workingStream := s.streamData(workingInbound.StreamSettings)
			delete(workingStream, "externalProxy")
			// streamData prunes tlsSettings; re-apply so SNI/ALPN survive
			// in the shape buildProxy reads.
			applyHostToStreamMap(workingStream, h)
			if proxy := s.buildProxy(&workingInbound, client, workingStream, s.SubService.hostRemark(inbound, client.Email, h)); len(proxy) > 0 {
				applyHostClientSettingsToClash(proxy, hostClientSettings(h))
				proxies = append(proxies, proxy)
				s.tplTrack.addHost(h)
			}
		}
		return proxies
	}
	stream := s.streamData(inbound.StreamSettings)
	externalProxies, ok := stream["externalProxy"].([]any)
	if !ok || len(externalProxies) == 0 {
		externalProxies = []any{map[string]any{
			"forceTls": "same",
			"dest":     host,
			"port":     float64(inbound.Port),
			"remark":   "",
		}}
	}
	delete(stream, "externalProxy")

	proxies := make([]map[string]any, 0, len(externalProxies))
	for _, ep := range externalProxies {
		// Comma-ok throughout, as in SubJsonService.getConfig: stored
		// inbound JSON (imports, API writes) is not guaranteed to carry
		// well-typed externalProxy entries, and one bad entry must skip
		// that entry rather than panic the whole subscription.
		extPrxy, ok := ep.(map[string]any)
		if !ok {
			continue
		}
		dest, ok := extPrxy["dest"].(string)
		if !ok {
			continue
		}
		port, ok := extPrxy["port"].(float64)
		if !ok {
			continue
		}
		workingInbound := *inbound
		workingInbound.Listen = dest
		workingInbound.Port = int(port)
		workingStream := cloneMap(stream)

		forceTls, _ := extPrxy["forceTls"].(string)
		switch forceTls {
		case "tls":
			if workingStream["security"] != "tls" {
				workingStream["security"] = "tls"
				workingStream["tlsSettings"] = map[string]any{}
			}
		case "none":
			if workingStream["security"] != "none" {
				workingStream["security"] = "none"
				delete(workingStream, "tlsSettings")
				delete(workingStream, "realitySettings")
			}
		}

		remark, _ := extPrxy["remark"].(string)
		proxy := s.buildProxy(&workingInbound, client, workingStream, remark)
		if len(proxy) > 0 {
			proxies = append(proxies, proxy)
			s.tplTrack.addHostless()
		}
	}
	return proxies
}

// buildWireguardProxies emits Clash `type: wireguard` proxies for a wg-c, awg or
// Xray-native wireguard client, one per device x endpoint, from the protocol
// services' structured params (the key material the stream-based builders do not
// carry). awg additionally emits mihomo's `amnezia-wg-option` obfuscation block.
//
// NOTE: mihomo's wireguard field names have drifted across versions; verify the awg
// output against the target client. wg-c uses only the stable, documented fields.
func (s *SubClashService) buildWireguardProxies(inbound *model.Inbound, client model.Client, host string, awg bool) []map[string]any {
	base := func(p service.WgcClientParams) map[string]any {
		proxy := map[string]any{
			"name":        s.SubService.genRemark(inbound, client.Email, p.Name),
			"type":        "wireguard",
			"server":      p.Host,
			"port":        p.Port,
			"udp":         true,
			"ip":          strings.TrimSuffix(p.Address, "/32"),
			"private-key": p.PrivateKey,
			"public-key":  p.PublicKey,
		}
		if p.PreSharedKey != "" {
			proxy["pre-shared-key"] = p.PreSharedKey
		}
		if p.MTU > 0 {
			proxy["mtu"] = p.MTU
		}
		if len(p.DNS) > 0 {
			proxy["dns"] = p.DNS
		}
		if len(p.AllowedIPs) > 0 {
			proxy["allowed-ips"] = p.AllowedIPs
		}
		return proxy
	}

	if awg {
		params, err := s.awgService.RenderClientParams(inbound, client.Email, host)
		if err != nil {
			logger.Error("SubClashService - awg RenderClientParams:", err)
			return nil
		}
		proxies := make([]map[string]any, 0, len(params))
		for _, p := range params {
			proxy := base(p.WgcClientParams)
			proxy["amnezia-wg-option"] = map[string]any{
				"jc": p.Jc, "jmin": p.Jmin, "jmax": p.Jmax,
				"s1": p.S1, "s2": p.S2,
				"h1": p.H1, "h2": p.H2, "h3": p.H3, "h4": p.H4,
			}
			proxies = append(proxies, proxy)
		}
		return proxies
	}

	if inbound.Protocol == model.WireGuard {
		// The endpoint is the inbound's own address (node-aware),
		// not the request host the wg-c/awg paths take: a native
		// wireguard inbound can live on a node, where the request
		// host names the panel and the proxy would dial a server
		// that does not serve it.
		params, err := service.RenderWireguardXrayParams(inbound, client.Email, s.SubService.resolveInboundAddress(inbound))
		if err != nil {
			logger.Error("SubClashService - wireguard RenderWireguardXrayParams:", err)
			return nil
		}
		proxies := make([]map[string]any, 0, len(params))
		for _, p := range params {
			proxies = append(proxies, base(p))
		}
		return proxies
	}

	params, err := s.wgcService.RenderClientParams(inbound, client.Email, host)
	if err != nil {
		logger.Error("SubClashService - wgc RenderClientParams:", err)
		return nil
	}
	proxies := make([]map[string]any, 0, len(params))
	for _, p := range params {
		proxies = append(proxies, base(p))
	}
	return proxies
}

// buildProxy builds one Clash proxy for an inbound/client pair and then
// applies the mihomo parse gate: a proxy whose SHAPE mihomo cannot parse
// at all is withheld from the Clash document entirely (see
// clashProxyMihomoCannotParse). The gate reads the finished proxy — its
// type and obfs fields — never the inbound's protocol, so a hysteria2
// inbound with salamander or no obfs keeps its Clash entry and only the
// exact unparseable shapes are dropped. Every emission path (hosts,
// External Proxy, multi-node fan-out) funnels through here, and nothing
// downstream of this function rewrites a proxy's type or obfs
// (applyHostClientSettingsToClash touches smux/ech-opts only), so this
// one gate covers the whole format.
func (s *SubClashService) buildProxy(inbound *model.Inbound, client model.Client, stream map[string]any, extraRemark string) map[string]any {
	proxy := s.buildProxyEntry(inbound, client, stream, extraRemark)
	if len(proxy) == 0 || clashProxyMihomoCannotParse(proxy) {
		return nil
	}
	return proxy
}

// clashProxyMihomoCannotParse reports whether a built Clash proxy
// carries a shape the mihomo builds subscribers run cannot parse. An
// unknown proxy type — or an unknown obfs value on a known type — is
// not a per-entry error in mihomo: it fails the WHOLE config file at
// load, so one such entry takes every other proxy in the subscription
// down with it. Withholding the entry is strictly better: the rest of
// the file loads, and the account still reaches the subscriber through
// the formats that can express it.
//
// The two shapes, both confirmed against mihomo v1.19.16 (the audit
// rig's build, of the generation the common Clash apps ship):
//
//   - type trusttunnel: newer mihomo grew the outbound (see
//     buildTrustTunnelProxy), the field builds do not know it. The raw
//     sub's tt:// link remains the delivery.
//   - hysteria2 with obfs gecko: mihomo speaks plain and salamander
//     Hy2 only; gecko is a sing-box-side mask. The raw hysteria2://
//     link and the sing-box outbound both carry gecko faithfully.
//
// Ali approved exactly these two drops on 2026-11-29. Anything else
// mihomo cannot express is already absent for its own documented
// reason in buildProxyEntry (naive, masque, shadowtls, snell, mieru).
func clashProxyMihomoCannotParse(proxy map[string]any) bool {
	switch proxy["type"] {
	case "trusttunnel":
		return true
	case "hysteria2":
		obfs, _ := proxy["obfs"].(string)
		return obfs == "gecko"
	}
	return false
}

func (s *SubClashService) buildProxyEntry(inbound *model.Inbound, client model.Client, stream map[string]any, extraRemark string) map[string]any {
	// Hysteria has its own transport + TLS model, applyTransport /
	// applySecurity don't fit. IsHysteria also covers the literal
	// "hysteria2" protocol string (#4081).
	if model.IsHysteria(inbound.Protocol) {
		return s.buildHysteriaProxy(inbound, client, extraRemark)
	}
	// Same story for anytls and tuic: mihomo declares a fixed set of keys per proxy
	// type and neither fits the network/tls shape below. naive is deliberately absent:
	// mihomo has no naive proxy type at all, so it falls through to the switch's
	// `default: return nil` and gets no Clash entry. Those accounts are delivered by
	// the raw sub's naive+https:// link instead.
	//
	// masque is absent for a harder reason than naive's: mihomo DOES declare a
	// `masque` proxy type, but it is a Cloudflare WARP client — it takes a
	// device private key and fixed tunnel addresses and has no username or
	// password field at all, so it cannot express an account on an Xray
	// MASQUE inbound (Basic-auth user/pass against an address pool). Emitting
	// one would produce a Clash entry that imports cleanly and can never
	// connect, which is worse than no entry: the account still reaches the
	// subscriber through the raw sub's masque:// link and the Xray-JSON sub.
	// shadowtls is absent: mihomo has no shadowtls (or shadow-tls
	// plugin) proxy type at all, so there is no Clash entry — the
	// account is delivered by the raw sub's ss:// plugin link and the
	// sing-box sub's outbound pair.
	//
	// snell is absent for a proven reason, not a missing feature:
	// mihomo's snell client speaks the shared-PSK form only (it has no
	// userkey field), and a plain-PSK client CANNOT authenticate to a
	// sing-box snell inbound that has users[] — the multi-user service
	// requires the userkey, and every panel snell client gets one. A
	// PSK-only entry therefore imported cleanly and could never
	// connect, which is worse than no entry (the project's no-fake
	// rule). The sing-box sub is the working Snell delivery: it carries
	// PSK + userkey.
	//
	// mieru is absent: mihomo HAS a mieru outbound, but its interop
	// with mita 3.40.0 was proven broken in the phase-2.10 battery
	// (timeouts, while the official client carried traffic on the same
	// server), so a Clash mieru entry would be another dead entry.
	// The account is delivered by the raw sub's mierus:// link for the
	// official client.
	switch inbound.Protocol {
	case model.ANYTLS:
		return s.buildAnytlsProxy(inbound, client, extraRemark)
	case model.TUIC:
		return s.buildTuicProxy(inbound, client, extraRemark)
	case model.TrustTunnel:
		return s.buildTrustTunnelProxy(inbound, client, extraRemark)
	case model.Snell, model.Mieru:
		return nil
	}

	proxy := map[string]any{
		"name":   s.SubService.genRemark(inbound, client.Email, extraRemark),
		"server": inbound.Listen,
		"port":   inbound.Port,
		"udp":    true,
	}

	network, _ := stream["network"].(string)
	if !s.applyTransport(proxy, network, stream) {
		return nil
	}

	switch inbound.Protocol {
	case model.VMESS:
		proxy["type"] = "vmess"
		proxy["uuid"] = client.ID
		proxy["alterId"] = 0
		cipher := client.Security
		if cipher == "" {
			cipher = "auto"
		}
		proxy["cipher"] = cipher
	case model.VLESS:
		proxy["type"] = "vless"
		proxy["uuid"] = client.ID
		if client.Flow != "" && network == "tcp" {
			proxy["flow"] = client.Flow
		}
		var inboundSettings map[string]any
		json.Unmarshal([]byte(inbound.Settings), &inboundSettings)
		if encryption, ok := inboundSettings["encryption"].(string); ok && encryption != "" {
			// mihomo's packet-encoding accepts only "packetaddr"/"xudp";
			// the VLESS encryption string (e.g. an mlkem768 suite) belongs
			// in `encryption`. Emitting it as packet-encoding made mihomo
			// reject the whole subscription config.
			proxy["encryption"] = encryption
		}
	case model.Trojan:
		proxy["type"] = "trojan"
		proxy["password"] = client.Password
	case model.Shadowsocks:
		proxy["type"] = "ss"
		proxy["password"] = client.Password
		var inboundSettings map[string]any
		json.Unmarshal([]byte(inbound.Settings), &inboundSettings)
		method, _ := inboundSettings["method"].(string)
		if method == "" {
			return nil
		}
		proxy["cipher"] = method
		if strings.HasPrefix(method, "2022") {
			if serverPassword, ok := inboundSettings["password"].(string); ok && serverPassword != "" {
				proxy["password"] = fmt.Sprintf("%s:%s", serverPassword, client.Password)
			}
		}
	default:
		return nil
	}

	security, _ := stream["security"].(string)
	if !s.applySecurity(proxy, security, stream) {
		return nil
	}

	return proxy
}

// buildHysteriaProxy produces a mihomo-compatible Clash entry for a
// Hysteria (v1) or Hysteria2 inbound. It reads `inbound.StreamSettings`
// directly instead of going through streamData/tlsData, because those
// helpers prune fields (like `allowInsecure` / the salamander obfs
// block) that the hysteria proxy wants preserved.
func (s *SubClashService) buildHysteriaProxy(inbound *model.Inbound, client model.Client, extraRemark string) map[string]any {
	var inboundSettings map[string]any
	_ = json.Unmarshal([]byte(inbound.Settings), &inboundSettings)

	proxyType := "hysteria2"
	authKey := "password"
	if v, ok := inboundSettings["version"].(float64); ok && int(v) == 1 {
		proxyType = "hysteria"
		authKey = "auth-str"
	}

	proxy := map[string]any{
		"name":   s.SubService.genRemark(inbound, client.Email, extraRemark),
		"type":   proxyType,
		"server": inbound.Listen,
		"port":   inbound.Port,
		"udp":    true,
		authKey:  client.Auth,
	}

	var rawStream map[string]any
	_ = json.Unmarshal([]byte(inbound.StreamSettings), &rawStream)

	// TLS details — hysteria always uses TLS.
	applyAlwaysOnTLS(proxy, rawStream)

	// Port hopping (1.9).
	if hop, ok := inboundHop(inbound); ok {
		proxy["ports"] = hop.colon()
		if hop.Interval > 0 {
			proxy["hop-interval"] = hop.Interval
		}
	}

	// Salamander/gecko obfs (Hysteria2). Read the same finalmask.udp
	// block the subscription link generator uses; mihomo speaks both
	// obfs types under the same obfs/obfs-password keys.
	if finalmask, ok := rawStream["finalmask"].(map[string]any); ok {
		if udpMasks, ok := finalmask["udp"].([]any); ok {
			for _, m := range udpMasks {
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
					proxy["obfs"] = maskType
					proxy["obfs-password"] = pw
					break
				}
			}
		}
	}

	return proxy
}

// buildAnytlsProxy produces a mihomo Clash entry for an AnyTLS inbound.
//
// It bypasses applyTransport/applySecurity because mihomo's anytls proxy is raw TCP
// plus TLS and nothing else: it declares neither `network` nor `tls`, and mihomo errors
// on a proxy carrying keys its type does not know.
//
// Be aware how narrow that makes this. Exactly ONE anytls stream configuration, plain
// tcp + tls, survives; every other one returns nil and the account vanishes from the
// Clash sub. Counting them, because the two obvious counts are both wrong: the transport
// picker (form/stream/stream_settings.html) renders tcp/ws/grpc/httpupgrade/xhttp for
// anytls, and REALITY is offered on only tcp/grpc/xhttp of those, so an operator can
// reach 3*3 + 2*2 = 13 combinations. The MODEL reaches 16, because canEnableTls() also
// accepts "http", which no longer has a select option. Either way, one gets a node.
//
// The drops are deliberate and each is a real mihomo limitation, not an omission: a
// non-tcp transport is inexpressible (mihomo's anytls declares no `network`), REALITY is
// refused outright (the maintainers have said they will not add it), and security=none
// would have mihomo handshake TLS against a plaintext listener. An entry that lied about
// any of those would fail in the handshake instead, which is worse than an absent node.
//
// Those accounts still reach the subscriber through the raw sub's anytls:// link, which
// describes them faithfully.
//
// KNOWN BLIND SPOT, deferred on purpose: this reads inbound.StreamSettings, so it judges
// the INBOUND's own security and not the ENDPOINT's. getProxies has already resolved each
// External Proxy entry's forceTls into the `stream` argument, which this ignores. Two
// consequences, in opposite directions:
//
//   - A TLS-offload inbound (nginx terminating TLS on the public port, plaintext to Xray
//     behind it) that ALSO carries an entry with forceTls=tls is dropped, although the
//     client speaks TLS end to end and a node would work. Note the "also": offload with
//     NO External Proxy advertises its own plaintext port, where dropping is correct. The
//     alert only lies when offload, a promoting entry AND a Clash subscriber coincide.
//   - An entry with forceTls=none on a TLS inbound still gets a node, which then
//     handshakes TLS against a plaintext endpoint and cannot connect.
//
// Gating on stream["security"] fixes both. It is not done here because the raw sub is
// already correct in both directions (genAnytlsLink resolves forceTls per endpoint the
// way genTrojanLink does), so the gap is confined to this builder and the browser
// predicate below, and those two have to land together.
//
// For whoever picks it up: anytlsClashDropReason()'s pinned cases encode SINGLE-INBOUND
// semantics (ws+reality reports the transport, tcp+reality names REALITY, tcp+none names
// TLS). Per-endpoint evaluation changes what "the reason" MEANS once two entries fail
// differently, so those assertions will not pass automatically, and passing them would
// not prove the rewrite correct either. The shape both sides agreed on: warn only when NO
// entry would yield a node, iterating entries instead of reading the inbound, with the
// reason derived from the set rather than from one configuration.
//
// MIRRORED IN THE BROWSER: anytlsClashDropReason() in web/html/modals/inbound_modal.html
// predicts these two early returns to warn the operator at edit time, and names WHICH
// reason applied. It cannot see this file. If a case here is added, removed or loosened
// (mihomo shipping AnyTLS-over-REALITY is the likely one), that predicate goes stale and
// starts confidently reporting a drop that did not happen, or missing one that did.
// That is worse than the silence it was built to fix. Change the two together.
func (s *SubClashService) buildAnytlsProxy(inbound *model.Inbound, client model.Client, extraRemark string) map[string]any {
	var rawStream map[string]any
	_ = json.Unmarshal([]byte(inbound.StreamSettings), &rawStream)

	if security, _ := rawStream["security"].(string); security != "tls" {
		return nil
	}
	if network, _ := rawStream["network"].(string); network != "" && network != "tcp" {
		return nil
	}

	proxy := map[string]any{
		"name":     s.SubService.genRemark(inbound, client.Email, extraRemark),
		"type":     "anytls",
		"server":   inbound.Listen,
		"port":     inbound.Port,
		"password": client.Password,
		"udp":      true,
	}
	applyAlwaysOnTLS(proxy, rawStream)
	return proxy
}

// buildTrustTunnelProxy produces the mihomo Clash entry shape for a
// trusttunnel inbound. mihomo's trusttunnel outbound is REAL in newer
// builds — unlike its mieru one — and was proven live in the
// phase-2.11 battery: mihomo v1.19.34 carried a 150 KB public download
// through the pinned v1.3.1 endpoint and the endpoint's per-user
// counters moved by the transferred size. Two fields are load-bearing,
// both learned from that battery: `sni` must name the endpoint's TLS
// hostname (mihomo defaults it to the server value, and the endpoint
// refuses a name hosts.toml does not carry), and `skip-cert-verify`
// must be set because the panel's endpoint certificate is self-signed
// (the entry stays correct if the operator later installs a publicly
// trusted cert — verification off is a superset).
//
// WITHHELD FROM CLASH since 2026-11-29: the mihomo builds subscribers
// actually run (v1.19.16 generation) do not know the trusttunnel type,
// and an unknown type fails the whole Clash file at load — one entry
// silently voided every other proxy in the subscription. Ali's call:
// buildProxy's parse gate (clashProxyMihomoCannotParse) drops this
// shape from the Clash document only. The builder stays, pinned by
// TestTrustTunnelProxyShape, for the mihomo generation that knows the
// type; today's delivery is the raw sub's tt:// link.
func (s *SubClashService) buildTrustTunnelProxy(inbound *model.Inbound, client model.Client, extraRemark string) map[string]any {
	if client.Password == "" {
		return nil
	}
	return map[string]any{
		"name":             s.SubService.genRemark(inbound, client.Email, extraRemark),
		"type":             "trusttunnel",
		"server":           inbound.Listen,
		"port":             inbound.Port,
		"username":         client.Email,
		"password":         client.Password,
		"sni":              service.TrustTunnelHostname(inbound),
		"skip-cert-verify": true,
		"udp":              true,
	}
}

// buildTuicProxy produces a mihomo Clash entry for a TUIC inbound.
//
// `alpn` is pinned to h3 instead of copied from tlsSettings. The server forces h3 while
// mihomo defaults to an EMPTY ALPN list, so anything else fails the handshake with
// nothing but "no application protocol" to go on.
func (s *SubClashService) buildTuicProxy(inbound *model.Inbound, client model.Client, extraRemark string) map[string]any {
	var inboundSettings map[string]any
	_ = json.Unmarshal([]byte(inbound.Settings), &inboundSettings)

	congestion, _ := inboundSettings["congestionControl"].(string)
	if congestion == "" {
		congestion = "cubic"
	}

	proxy := map[string]any{
		"name":                  s.SubService.genRemark(inbound, client.Email, extraRemark),
		"type":                  "tuic",
		"server":                inbound.Listen,
		"port":                  inbound.Port,
		"uuid":                  client.ID,
		"password":              client.Password,
		"udp":                   true,
		"congestion-controller": congestion,
		"udp-relay-mode":        "native",
	}

	var rawStream map[string]any
	_ = json.Unmarshal([]byte(inbound.StreamSettings), &rawStream)
	applyAlwaysOnTLS(proxy, rawStream)
	proxy["alpn"] = []string{"h3"}

	// The panel stores whole seconds; mihomo's heartbeat-interval is milliseconds.
	if heartbeat, ok := inboundSettings["heartbeat"].(float64); ok && heartbeat > 0 {
		proxy["heartbeat-interval"] = int(heartbeat) * 1000
	}
	if zeroRtt, ok := inboundSettings["zeroRttHandshake"].(bool); ok && zeroRtt {
		proxy["reduce-rtt"] = true
	}
	return proxy
}

// applyAlwaysOnTLS fills in the mihomo TLS fields for the protocols whose TLS is not
// optional (hysteria, anytls, tuic). It reads inbound.StreamSettings raw rather than the
// streamData()-pruned map, because that helper drops exactly the fields wanted here
// (allowInsecure, the client fingerprint).
func applyAlwaysOnTLS(proxy map[string]any, rawStream map[string]any) {
	tlsSettings, ok := rawStream["tlsSettings"].(map[string]any)
	if !ok {
		return
	}
	if serverName, ok := tlsSettings["serverName"].(string); ok && serverName != "" {
		proxy["sni"] = serverName
	}
	if alpnList, ok := tlsSettings["alpn"].([]any); ok && len(alpnList) > 0 {
		out := make([]string, 0, len(alpnList))
		for _, a := range alpnList {
			if s, ok := a.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		if len(out) > 0 {
			proxy["alpn"] = out
		}
	}
	if inner, ok := tlsSettings["settings"].(map[string]any); ok {
		if insecure, ok := inner["allowInsecure"].(bool); ok && insecure {
			proxy["skip-cert-verify"] = true
		}
		if fp, ok := inner["fingerprint"].(string); ok && fp != "" {
			proxy["client-fingerprint"] = fp
		}
	}
	// The panel-generated self-signed cert cannot verify either; the
	// verdict is read off the certificate itself (streamkeys.go), so
	// an inbound with a genuine cert is never flagged.
	if selfSigned, _ := tlsSelfSigned(tlsSettings); selfSigned {
		proxy["skip-cert-verify"] = true
	}
}

func (s *SubClashService) applyTransport(proxy map[string]any, network string, stream map[string]any) bool {
	switch network {
	case "", "tcp":
		proxy["network"] = "tcp"
		tcp, _ := stream["tcpSettings"].(map[string]any)
		if tcp != nil {
			header, _ := tcp["header"].(map[string]any)
			if header != nil {
				typeStr, _ := header["type"].(string)
				if typeStr != "" && typeStr != "none" {
					return false
				}
			}
		}
		return true
	case "ws":
		proxy["network"] = "ws"
		ws, _ := stream["wsSettings"].(map[string]any)
		wsOpts := map[string]any{}
		if ws != nil {
			if path, ok := ws["path"].(string); ok && path != "" {
				wsOpts["path"] = path
			}
			host := ""
			if v, ok := ws["host"].(string); ok && v != "" {
				host = v
			} else if headers, ok := ws["headers"].(map[string]any); ok {
				host = searchHost(headers)
			}
			if host != "" {
				wsOpts["headers"] = map[string]any{"Host": host}
			}
		}
		if len(wsOpts) > 0 {
			proxy["ws-opts"] = wsOpts
		}
		return true
	case "grpc":
		proxy["network"] = "grpc"
		grpc, _ := stream["grpcSettings"].(map[string]any)
		grpcOpts := map[string]any{}
		if grpc != nil {
			if serviceName, ok := grpc["serviceName"].(string); ok && serviceName != "" {
				grpcOpts["grpc-service-name"] = serviceName
			}
		}
		if len(grpcOpts) > 0 {
			proxy["grpc-opts"] = grpcOpts
		}
		return true
	case "http":
		// Sidecar transport (phase 2.5): mihomo speaks the plain HTTP
		// (H2) transport, so sidecar http inbounds ARE delivered here.
		proxy["network"] = "http"
		hs, _ := stream["httpSettings"].(map[string]any)
		httpOpts := map[string]any{}
		if hs != nil {
			if p, ok := hs["path"].(string); ok && p != "" {
				httpOpts["path"] = []string{p}
			}
			hosts := []string{}
			switch hv := hs["host"].(type) {
			case []any:
				for _, e := range hv {
					if s, ok := e.(string); ok && s != "" {
						hosts = append(hosts, s)
					}
				}
			case string:
				if hv != "" {
					hosts = append(hosts, hv)
				}
			}
			if len(hosts) > 0 {
				httpOpts["headers"] = map[string]any{"Host": hosts}
			}
			if m, ok := hs["method"].(string); ok && m != "" {
				httpOpts["method"] = m
			}
		}
		if len(httpOpts) > 0 {
			proxy["http-opts"] = httpOpts
		}
		return true
	case "quic":
		// Sidecar transport (phase 2.5): mihomo has NO quic transport,
		// so a quic inbound cannot be expressed in Clash at all and is
		// skipped (the caller drops the proxy when this returns false).
		return false
	default:
		return false
	}
}

func (s *SubClashService) applySecurity(proxy map[string]any, security string, stream map[string]any) bool {
	switch security {
	case "", "none":
		proxy["tls"] = false
		return true
	case "tls":
		proxy["tls"] = true
		tlsSettings, _ := stream["tlsSettings"].(map[string]any)
		if tlsSettings != nil {
			if serverName, ok := tlsSettings["serverName"].(string); ok && serverName != "" {
				proxy["servername"] = serverName
				switch proxy["type"] {
				case "trojan":
					proxy["sni"] = serverName
				}
			}
			if fingerprint, ok := tlsSettings["fingerprint"].(string); ok && fingerprint != "" {
				proxy["client-fingerprint"] = fingerprint
			}
			// Marker carried through tlsData's pruning (see there):
			// the panel-generated self-signed cert cannot verify.
			if selfSigned, ok := tlsSettings["selfSigned"].(bool); ok && selfSigned {
				proxy["skip-cert-verify"] = true
			}
		}
		return true
	case "reality":
		proxy["tls"] = true
		realitySettings, _ := stream["realitySettings"].(map[string]any)
		if realitySettings == nil {
			return false
		}
		if serverName, ok := realitySettings["serverName"].(string); ok && serverName != "" {
			proxy["servername"] = serverName
		}
		realityOpts := map[string]any{}
		if publicKey, ok := realitySettings["publicKey"].(string); ok && publicKey != "" {
			realityOpts["public-key"] = publicKey
		}
		if shortID, ok := realitySettings["shortId"].(string); ok && shortID != "" {
			realityOpts["short-id"] = shortID
		}
		if len(realityOpts) > 0 {
			proxy["reality-opts"] = realityOpts
		}
		if fingerprint, ok := realitySettings["fingerprint"].(string); ok && fingerprint != "" {
			proxy["client-fingerprint"] = fingerprint
		}
		return true
	default:
		return false
	}
}

func (s *SubClashService) streamData(stream string) map[string]any {
	var streamSettings map[string]any
	json.Unmarshal([]byte(stream), &streamSettings)
	security, _ := streamSettings["security"].(string)
	switch security {
	case "tls":
		if tlsSettings, ok := streamSettings["tlsSettings"].(map[string]any); ok {
			streamSettings["tlsSettings"] = s.tlsData(tlsSettings)
		}
	case "reality":
		if realitySettings, ok := streamSettings["realitySettings"].(map[string]any); ok {
			streamSettings["realitySettings"] = s.realityData(realitySettings)
		}
	}
	delete(streamSettings, "sockopt")
	return streamSettings
}

func (s *SubClashService) tlsData(tData map[string]any) map[string]any {
	tlsData := make(map[string]any, 1)
	tlsClientSettings, _ := tData["settings"].(map[string]any)
	tlsData["serverName"] = tData["serverName"]
	tlsData["alpn"] = tData["alpn"]
	if fingerprint, ok := tlsClientSettings["fingerprint"].(string); ok {
		tlsData["fingerprint"] = fingerprint
	}
	// The certificates themselves are pruned here, but whether the
	// cert is the panel-generated self-signed one must survive the
	// pruning: applySecurity turns it into skip-cert-verify, and a
	// link that verifies a self-signed cert can never connect. The
	// marker is internal to the pruned map — builders read named
	// fields only, so it never leaks into the emitted YAML.
	if selfSigned, _ := tlsSelfSigned(tData); selfSigned {
		tlsData["selfSigned"] = true
	}
	return tlsData
}

func (s *SubClashService) realityData(rData map[string]any) map[string]any {
	rDataOut := make(map[string]any, 1)
	// realityPublicKey derives from the private key when storage
	// never wrote a publicKey: a reality-opts block without
	// public-key is an entry mihomo cannot connect, which is what
	// inbounds created without settings.publicKey used to emit.
	if publicKey := realityPublicKey(rData); publicKey != "" {
		rDataOut["publicKey"] = publicKey
	}
	rDataOut["fingerprint"] = realityFingerprint(rData)
	if serverNames, ok := rData["serverNames"].([]any); ok && len(serverNames) > 0 {
		rDataOut["serverName"] = fmt.Sprint(serverNames[0])
	}
	if shortIDs, ok := rData["shortIds"].([]any); ok && len(shortIDs) > 0 {
		rDataOut["shortId"] = fmt.Sprint(shortIDs[0])
	}
	return rDataOut
}

func cloneMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}
