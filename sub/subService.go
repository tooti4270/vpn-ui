package sub

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"maps"
	"net"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/goccy/go-json"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/util/random"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// SubService provides business logic for generating subscription links and managing subscription data.
type SubService struct {
	address     string
	showInfo    bool
	remarkModel string
	datepicker  string
	// scope is the state of the ONE response being rendered: which identities it
	// spans, what each one's real quota is, and which node names have been handed
	// out. Nil on the shared instance the router builds, and set on the per-response
	// copy forResponse returns; every reader of it is nil-safe, so a caller that
	// generates a single link without going through GetSubs (the tests, the panel's
	// own link buttons) keeps working unchanged.
	scope *subScope
	// subURLs carries this subscription's per-format URLs for the client
	// template context (2.7), set by the controller through the format
	// services' *For entry points and copied here by forResponse.
	subURLs SubURLs
	// hostVars caches the parsed admin custom host-template variables
	// (phase 1.2) for this service instance; nil = not read yet.
	hostVars       map[string]string
	inboundService service.InboundService
	settingService service.SettingService
	sshService     service.SshService
	wgcService     service.WgcService
	awgService     service.AwgService
	greService     service.GreService
	openvpnService service.OpenVpnService
}

// NewSubService creates a new subscription service with the given configuration.
// epRemark reads an externalProxy entry's remark with comma-ok: stored
// inbound JSON (imports, API writes) is not guaranteed to carry a string
// remark, and an unchecked assertion here panicked the whole subscription.
func epRemark(ep map[string]any) string {
	remark, _ := ep["remark"].(string)
	return remark
}

func NewSubService(showInfo bool, remarkModel string) *SubService {
	return &SubService{
		showInfo:    showInfo,
		remarkModel: remarkModel,
	}
}

// forResponse returns a service scoped to ONE subscription response.
//
// The router builds a single SubService at start-up and every request is served by
// it, while GetSubs writes the caller's host onto it before generating links: two
// subscribers fetching at once can already be handed each other's address. This
// closes that for the request-scoped fields, and more importantly keeps the
// per-response maps in subScope off the shared instance, where a concurrent write
// would panic the process rather than merely return the wrong host.
//
// The protocol services are rebuilt as zero values rather than copied across, and
// that is not a shortcut: nothing ever assigns them (NewSubService sets the two
// display settings and nothing else), so a fresh one is the same object, while
// WgcService, AwgService and GreService each carry a sync.Mutex that must not be
// copied at all. If one of them ever does need configuring, it has to be carried
// here BY POINTER, or the response will quietly render against an unconfigured one.
func (s *SubService) forResponse() *SubService {
	return &SubService{
		address:     s.address,
		showInfo:    s.showInfo,
		remarkModel: s.remarkModel,
		datepicker:  s.datepicker,
		scope:       newSubScope(),
		subURLs:     s.subURLs,
	}
}

// resolveDatepicker returns the calendar the subscriber page renders dates in.
//
// It reads the setting rather than trusting s.datepicker alone because the two
// halves of a page render run on DIFFERENT service instances: the controller calls
// GetSubs (which works on the per-response copy forResponse returns) and then
// BuildPageData on the shared one, so a value stashed on the copy is not there to
// be read back. Answering "gregorian" for a panel configured on the Jalali calendar
// is a silent wrong answer, not a missing one.
func (s *SubService) resolveDatepicker() string {
	if s.datepicker != "" {
		return s.datepicker
	}
	datepicker, err := s.settingService.GetDatepicker()
	if err != nil || datepicker == "" {
		return "gregorian"
	}
	return datepicker
}

// resolveTraffic answers with the traffic figures one membership reports, and says
// where they came from:
//
//   - accountBacked: the row is the ACCOUNT's (quota and expiry from the account,
//     usage from its single client_traffics row), so the header has to count it
//     once however many inbounds serve that account.
//   - exists: there are figures at all. The Show Info suffix is skipped without
//     them, which is what an account that has never been counted gets.
//
// The per-inbound fallback is the legacy path, unchanged, and is what an unmigrated
// panel keeps using.
func (s *SubService) resolveTraffic(inbound *model.Inbound, email string) (traffic xray.ClientTraffic, accountBacked bool, exists bool) {
	if row, ok := s.scope.traffic(email); ok {
		return row, true, true
	}
	row, ok := s.getClientTraffics(inbound.ClientStats, email)
	return row, false, ok
}

// GetSubs retrieves subscription links for a given subscription ID and host.
func (s *SubService) GetSubs(subId string, host string) ([]string, int64, xray.ClientTraffic, error) {
	s = s.forResponse()
	s.address = host
	var result []string
	var traffic xray.ClientTraffic
	usage := newSubUsage()
	inbounds, err := s.getInboundsBySubId(subId)
	if err != nil {
		return nil, 0, traffic, err
	}

	if len(inbounds) == 0 {
		return nil, 0, traffic, common.NewError("No inbounds found with ", subId)
	}

	s.datepicker = s.resolveDatepicker()
	for _, inbound := range inbounds {
		clients, err := s.inboundService.GetClients(inbound)
		if err != nil {
			logger.Error("SubService - GetClients: Unable to get clients from inbound")
		}
		if clients == nil {
			continue
		}
		if len(inbound.Listen) > 0 && inbound.Listen[0] == '@' {
			listen, port, streamSettings, err := s.getFallbackMaster(inbound.Listen, inbound.StreamSettings)
			if err == nil {
				inbound.Listen = listen
				inbound.Port = port
				inbound.StreamSettings = streamSettings
			}
		}
		for _, client := range clients {
			if client.Enable && client.SubID == subId {
				// Count every matching client's usage so the subscriber page shows the
				// account's remaining traffic/days for ALL protocols, including ones with
				// no raw link (wg-c/awg deliver via the Clash sub and gre via the page's
				// config downloads; the credential VPNs add a connection-info line via
				// getLink).
				ct, accountBacked, _ := s.resolveTraffic(inbound, client.Email)
				usage.add(client.Email, ct, accountBacked)
				if link := s.getLinks(inbound, client.Email); link != "" {
					result = append(result, link)
				}
			}
		}
	}

	return result, usage.lastOnline, usage.result(), nil
}

// getInboundsBySubId returns every enabled inbound holding a client with this subId.
//
// The protocol list is a maintenance trap worth knowing about: a protocol missing
// from it is invisible to the whole subscription layer (no link, no quota, no page
// entry) with nothing logged, and there is no compile-time tie to model's protocol
// constants to catch the omission.
//
// The JSON_VALID guard is not decoration. SQLite's JSON functions RAISE on
// malformed input rather than returning null, and the cross join evaluates
// JSON_EXTRACT once per inbound row, so a single settings blob that is not valid
// JSON (an ImportDB of a hand-edited backup is the realistic way in) failed this
// query outright and took down EVERY subscription on the panel with a bare
// "Error!", not just the one broken inbound's. Guarding the argument itself rather
// than adding a WHERE term is deliberate: a WHERE term only works while the planner
// happens to evaluate it first.
func (s *SubService) getInboundsBySubId(subId string) ([]*model.Inbound, error) {
	db := database.GetDB()
	var inbounds []*model.Inbound
	// allow "hysteria2" so imports stored with the literal v2 protocol
	// string still surface here (#4081)
	//
	// "masque" IS in the list below: the bundled core (upstream v26.11.9
	// + the local patch set, build/core/PORTING.md) has the masque
	// transport, so subscriptions deliver it like every other protocol.
	//
	// Ordered by id so the response is stable across refreshes: an account served on
	// several inbounds is rendered in membership order, and the node-name
	// disambiguation in subScope.uniqueName leaves the FIRST claimant's name alone,
	// so an unspecified order would let a subscriber's node names shuffle between
	// polls. SQLite already returns rowid order for this shape; this pins it.
	err := db.Model(model.Inbound{}).Preload("ClientStats").Where(`id in (
		SELECT DISTINCT inbounds.id
		FROM inbounds,
			JSON_EACH(CASE WHEN JSON_VALID(inbounds.settings)
				THEN JSON_EXTRACT(inbounds.settings, '$.clients') ELSE '[]' END) AS client
		WHERE
			protocol in ('vmess','vless','trojan','shadowsocks','hysteria','hysteria2','anytls','tuic','naive','masque','shadowtls','snell','mieru','trusttunnel','mtproto','ssh','wg-c','awg','wireguard','gre','openvpn','l2tp','pptp','openconnect','sstp','ikev2')
			AND JSON_EXTRACT(client.value, '$.subId') = ? AND enable = ?
	)`, subId, true).Order("id ASC").Find(&inbounds).Error
	if err != nil {
		return nil, err
	}
	return inbounds, nil
}

// getClientTraffics finds an email's row among an inbound's preloaded stats. The
// second return distinguishes "no row" from a row that is genuinely all zeroes,
// which is what decides whether a remark gets a Show Info suffix at all.
func (s *SubService) getClientTraffics(traffics []xray.ClientTraffic, email string) (xray.ClientTraffic, bool) {
	for _, traffic := range traffics {
		if traffic.Email == email {
			return traffic, true
		}
	}
	return xray.ClientTraffic{}, false
}

func (s *SubService) getFallbackMaster(dest string, streamSettings string) (string, int, string, error) {
	db := database.GetDB()
	var inbound *model.Inbound
	err := db.Model(model.Inbound{}).
		Where("JSON_TYPE(settings, '$.fallbacks') = 'array'").
		Where("EXISTS (SELECT * FROM json_each(settings, '$.fallbacks') WHERE json_extract(value, '$.dest') = ?)", dest).
		Find(&inbound).Error
	if err != nil {
		return "", 0, "", err
	}

	var stream map[string]any
	json.Unmarshal([]byte(streamSettings), &stream)
	if stream == nil {
		// Empty/invalid fallback stream blob: assigning into the nil map
		// below panicked.
		stream = map[string]any{}
	}
	var masterStream map[string]any
	json.Unmarshal([]byte(inbound.StreamSettings), &masterStream)
	stream["security"] = masterStream["security"]
	stream["tlsSettings"] = masterStream["tlsSettings"]
	stream["externalProxy"] = masterStream["externalProxy"]
	modifiedStream, _ := json.MarshalIndent(stream, "", "  ")

	return inbound.Listen, inbound.Port, string(modifiedStream), nil
}

func (s *SubService) getLink(inbound *model.Inbound, email string) string {
	switch inbound.Protocol {
	case "vmess":
		return s.genVmessLink(inbound, email)
	case "vless":
		return s.genVlessLink(inbound, email)
	case "trojan":
		return s.genTrojanLink(inbound, email)
	case "shadowsocks":
		return s.genShadowsocksLink(inbound, email)
	case "hysteria", "hysteria2":
		return s.genHysteriaLink(inbound, email)
	case "anytls":
		return s.genAnytlsLink(inbound, email)
	case "tuic":
		return s.genTuicLink(inbound, email)
	case "masque":
		return s.genMasqueLink(inbound, email)
	case "shadowtls":
		return s.genShadowTlsLink(inbound, email)
	case "mieru":
		return s.genMieruLink(inbound, email)
	case "trusttunnel":
		return s.genTrustTunnelLink(inbound, email)
	case "snell":
		// No snell share link exists in any client ecosystem: snell
		// travels in configs (the sing-box sub carries the outbound —
		// the only working delivery, since a users[] server requires
		// the userkey a Clash PSK entry cannot carry), never as a
		// URI. Returning ""
		// keeps the account out of the raw link list rather than
		// inventing a link nothing can import; its usage still counts
		// towards the Subscription-Userinfo header.
		return ""
	case "naive":
		return s.genNaiveLink(inbound, email)
	case "mtproto":
		// tg:// is the link Telegram itself imports, but no proxy client can parse it,
		// so the account would contribute nothing a subscription importer recognises.
		// The card is what makes the account appear (with its usage) in those clients.
		return joinLinks(s.genMtprotoLink(inbound, email), s.genConnectionCard(inbound, email))
	case "ssh":
		// Same split: ssh:// here is the Shadowrocket/base64 form (service.sshShareLink),
		// which subscription importers do not read either.
		return joinLinks(s.genSshLink(inbound, email), s.genConnectionCard(inbound, email))
	case "wg-c", "awg", "wireguard":
		// A real, importable link rather than a card: Xray/sing-box clients speak
		// WireGuard, so these accounts get a working entry. The full-fidelity .conf
		// still comes from the Clash sub and the per-client modal. The Xray-native
		// "wireguard" protocol joins here: it was missing from this switch (and
		// from getInboundsBySubId's protocol list), so those accounts were
		// invisible to the whole subscription layer despite holding minted keys.
		return s.genWireguardLink(inbound, email)
	case "openvpn", "l2tp", "pptp", "openconnect", "sstp", "ikev2":
		// Username/password VPNs have no importable proxy URI at all, so the entry is
		// a connection card: parseable enough for a client to accept the account and
		// show its quota, with the credentials in the name.
		return s.genConnectionCard(inbound, email)
	case "gre":
		// No entry at all, deliberately. GRE's peer is a ROUTER: there is no app to paste
		// a URI into, and there is no port for one to name either, since GRE is IP protocol
		// 47 and the inbound's port column only holds a synthetic unique value nothing
		// binds. A card here was therefore a trojan:// link to a dead port, which every
		// client then offered as a connectable node. The account reaches the subscriber
		// through the config-file downloads instead, and its usage still counts towards the
		// page and the Subscription-Userinfo header, which GetSubs accumulates whether or
		// not a link comes out.
		return ""
	}
	return ""
}

// joinLinks joins the per-protocol entries of one account with "\n", the same
// convention genHysteriaLink uses for its external-proxy fan-out (the raw sub endpoint
// splits them back apart), skipping the ones that came out empty.
func joinLinks(links ...string) string {
	out := make([]string, 0, len(links))
	for _, l := range links {
		if l != "" {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// --- New-protocol raw links: MTProto tg:// and SSH ssh:// ---

// mtprotoModeOrder mirrors MtprotoUser.enabledModes() (web/assets/js/model/inbound.js)
// so the Go and JS links come out in the same order.
var mtprotoModeOrder = []string{"classic", "secure", "tls"}

// mtprotoSecretFor mirrors MtprotoUser.secretFor() byte for byte. The default domain
// is applied BEFORE the trim (JS: (this.tlsDomain||"www.google.com").trim()), so a
// whitespace-only domain yields an empty hex suffix; replicated deliberately.
func mtprotoSecretFor(secret, mode, tlsDomain string) string {
	switch mode {
	case "secure":
		return "dd" + secret
	case "tls":
		domain := tlsDomain
		if domain == "" {
			domain = "www.google.com"
		}
		domain = strings.TrimSpace(domain)
		return "ee" + secret + hex.EncodeToString([]byte(domain)) // lowercase hex == JS padStart(2,"0")
	default:
		return secret
	}
}

// encodeURIComponentGo replicates JS encodeURIComponent. url.QueryEscape is NOT a
// substitute: it escapes ! * ' ( ) and encodes space as '+' rather than %20. Each
// UTF-8 byte is percent-encoded, so walk bytes.
func encodeURIComponentGo(s string) string {
	const keep = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.!~*'()"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(keep, s[i]) >= 0 {
			b.WriteByte(s[i])
		} else {
			fmt.Fprintf(&b, "%%%02X", s[i])
		}
	}
	return b.String()
}

// genMtprotoLink emits one tg://proxy link per enabled mode per endpoint, identical to
// MtprotoUser.links(). The links are "\n"-joined (the same convention genHysteriaLink
// uses for its external-proxy fan-out); the raw sub endpoint splits them back apart.
func (s *SubService) genMtprotoLink(inbound *model.Inbound, email string) string {
	if inbound.Protocol != model.MTPROTO {
		return ""
	}
	clients, _ := s.inboundService.GetClients(inbound)
	idx := findClientIndex(clients, email)
	if idx < 0 {
		return ""
	}
	c := clients[idx]

	// The modes and the FakeTLS domain belong to the INBOUND, not the subscriber's client
	// entry: telemt applies one FakeTLS domain per process and writes its mode map from
	// the inbound's set, so a link built off the old per-client keys would offer
	// transports the proxy refuses. Resolved through the panel's own reader rather than a
	// local struct so an inbound still in the pre-move shape (a restored backup, an API
	// write, the window before the startup lift runs) yields the same links here as the
	// config the daemon is given. Unparseable settings resolve to no mode and no link,
	// which is what a decode error produced before.
	proxy := service.MtprotoInboundPolicyOf(inbound.Settings)

	type endpoint struct {
		host string
		port int
	}
	var endpoints []endpoint
	// Mirror links() EXACTLY: no empty-dest filter, no port fallback. Diverging here
	// would break byte-for-byte parity with the JS-generated links.
	//
	// Three tiers, most specific first. The account's own list wins outright over the
	// inbound's rather than adding to it: both answer "where do this account's links
	// point", so merging would keep handing out the endpoint the operator overrode.
	// Hosts (1.1) take precedence over both External Proxy tiers.
	hosts := s.enabledHosts(inbound.Id)
	switch {
	case len(hosts) > 0:
		for _, h := range hosts {
			h = s.resolveHost(h, email)
			endpoints = append(endpoints, endpoint{host: s.hostAddress(h, inbound, email), port: hostPort(h, inbound)})
		}
	case len(c.ExternalProxy) > 0:
		for _, ep := range c.ExternalProxy {
			endpoints = append(endpoints, endpoint{host: ep.Dest, port: ep.Port})
		}
	case len(proxy.ExternalProxy) > 0:
		for _, ep := range proxy.ExternalProxy {
			endpoints = append(endpoints, endpoint{host: ep.Dest, port: ep.Port})
		}
	default:
		endpoints = append(endpoints, endpoint{host: s.address, port: inbound.Port})
	}

	var links []string
	for _, ep := range endpoints {
		for _, mode := range mtprotoModeOrder {
			if !proxy.ModeEnabled(mode) {
				continue
			}
			links = append(links, "tg://proxy?server="+encodeURIComponentGo(ep.host)+
				"&port="+strconv.Itoa(ep.port)+
				"&secret="+mtprotoSecretFor(c.Secret, mode, proxy.TlsDomain))
		}
	}
	return strings.Join(links, "\n")
}

// genSshLink reuses the SSH service's own config renderer so a subscription entry is
// identical to the per-client config modal by construction (SSH external proxies are
// inbound-level, not on model.Client, so the link cannot be rebuilt from the client).
func (s *SubService) genSshLink(inbound *model.Inbound, email string) string {
	if inbound.Protocol != model.SSH {
		return ""
	}
	cfgs, err := s.sshService.RenderClientConfigs(inbound, email, s.address)
	if err != nil {
		return ""
	}
	links := make([]string, 0, len(cfgs))
	for _, cfg := range cfgs {
		if cfg.Link != "" {
			links = append(links, cfg.Link)
		}
	}
	return strings.Join(links, "\n")
}

// genConnectionCard produces the subscription entry for the protocols Xray-core has no
// outbound for: the username/password VPNs (l2tp, pptp, openvpn, openconnect, sstp,
// ikev2) plus mtproto and ssh, whose own links (tg://, the base64 ssh://) no
// subscription importer reads.
//
// It is deliberately a `trojan://` URI rather than the plain-text summary this used to
// emit. A subscription client keeps only the lines it can parse, so a plain-text line
// left the account with NO entry: the group imported as empty and the quota/expiry the
// Subscription-Userinfo header carries had nothing to attach to. The card is that entry.
// Its host:port is the real VPN endpoint and its password field the real credential, so
// nothing about it is invented; it simply cannot be dialled by a proxy client, which is
// true of the protocol either way.
//
// The name comes from genRemark, so it carries the same remaining-traffic and
// remaining-days suffixes an Xray node's name gets when Show Info is on, and the
// credentials ride along in it, since the name is all a client displays.
func (s *SubService) genConnectionCard(inbound *model.Inbound, email string) string {
	clients, _ := s.inboundService.GetClients(inbound)
	idx := findClientIndex(clients, email)
	if idx < 0 {
		return ""
	}
	c := clients[idx]

	server := s.address
	if l := strings.TrimSpace(inbound.Listen); l != "" && l != "0.0.0.0" {
		server = l
	}

	// What goes in the URI's credential slot: the account's own secret, so the card
	// carries no filler. ikev2 in psk/eap-tls mode has an email-only account with no
	// password, hence the fallback.
	secret := c.Password
	if inbound.Protocol == model.MTPROTO {
		secret = c.Secret
	}
	if secret == "" {
		secret = email
	}

	// The login name is NOT always the account email. The RADIUS protocols accept
	// either (radius.go matches client.ID or client.Email), but the SSH gateway compares
	// the client id alone (SshService.lookupAccount), so showing the email there would
	// hand the subscriber a username that cannot log in. mtproto has no username at all:
	// the secret IS the credential.
	var settings map[string]any
	_ = json.Unmarshal([]byte(inbound.Settings), &settings)

	protoLabel := protocolLabel(inbound.Protocol)
	if inbound.Protocol == model.L2TP {
		if en, ok := settings["ipsecEnable"].(bool); ok && !en {
			protoLabel = "L2TP"
		}
	}

	details := []string{protoLabel}
	switch inbound.Protocol {
	case model.MTPROTO:
		if c.Secret != "" {
			details = append(details, "secret="+c.Secret)
		}
	case model.SSH:
		details = append(details, "user="+c.ID)
		if c.Password != "" {
			details = append(details, "pass="+c.Password)
		}
	default:
		username := c.ID
		if strings.TrimSpace(username) == "" {
			username = email
		}
		details = append(details, "user="+username)
		if c.Password != "" {
			details = append(details, "pass="+c.Password)
		}
	}

	// The pre-shared key lives at the inbound level for the protocols that use one.
	switch inbound.Protocol {
	case model.L2TP:
		if en, _ := settings["ipsecEnable"].(bool); en {
			if psk, _ := settings["ipsecPsk"].(string); strings.TrimSpace(psk) != "" {
				details = append(details, "psk="+psk)
			}
		}
	case model.IKEV2:
		if mode, _ := settings["authMode"].(string); mode == "psk" {
			if psk, _ := settings["psk"].(string); strings.TrimSpace(psk) != "" {
				details = append(details, "psk="+psk)
			}
		}
	}

	type cardEndpoint struct {
		host   string
		port   int
		remark string
	}
	var endpoints []cardEndpoint

	// Hosts (1.1) take precedence over External Proxy on the card too.
	if hosts := s.enabledHosts(inbound.Id); len(hosts) > 0 {
		for _, h := range hosts {
			h = s.resolveHost(h, email)
			endpoints = append(endpoints, cardEndpoint{
				host:   s.hostAddress(h, inbound, email),
				port:   hostPort(h, inbound),
				remark: s.hostRemark(inbound, email, h),
			})
		}
	}

	// Check if externalProxy is defined in inbound.Settings
	if len(endpoints) == 0 {
		if rawEps, ok := settings["externalProxy"].([]any); ok && len(rawEps) > 0 {
			for _, raw := range rawEps {
				if epMap, ok := raw.(map[string]any); ok {
					dest, _ := epMap["dest"].(string)
					dest = strings.TrimSpace(dest)
					if dest == "" {
						continue
					}
					port := 0
					switch p := epMap["port"].(type) {
					case float64:
						port = int(p)
					case int:
						port = p
					}
					if port <= 0 {
						port = inbound.Port
					}
					remark, _ := epMap["remark"].(string)
					endpoints = append(endpoints, cardEndpoint{
						host:   dest,
						port:   port,
						remark: strings.TrimSpace(remark),
					})
				}
			}
		}
	}

	if len(endpoints) == 0 {
		endpoints = append(endpoints, cardEndpoint{
			host: server,
			port: inbound.Port,
		})
	}

	// No query params on purpose: `trojan://secret@host:port#name` is the shape every
	// importer handles, and each extra parameter is one more thing a strict parser can
	// reject. url.URL escapes the credential and the fragment (spaces as %20, not '+',
	// which a fragment must have).
	baseDetails := strings.Join(details, " ")
	cards := make([]string, 0, len(endpoints))
	for _, ep := range endpoints {
		fullDetails := baseDetails
		if ep.remark != "" {
			fullDetails = baseDetails + " (" + ep.remark + ")"
		}
		u := url.URL{
			Scheme:   "trojan",
			User:     url.User(secret),
			Host:     net.JoinHostPort(ep.host, strconv.Itoa(ep.port)),
			Fragment: s.genRemark(inbound, email, fullDetails),
		}
		cards = append(cards, u.String())
	}
	return strings.Join(cards, "\n")
}

// genWireguardLink emits an importable wireguard:// link per device x endpoint for a
// wg-c, awg or Xray-native wireguard account, in the same shape the panel already hands
// out for native WireGuard inbounds (Inbound.getWireguardLink in
// web/assets/js/model/inbound.js): the client private key as the userinfo, the server
// key/address/mtu as query params. The keys come from the protocol services, which are
// the only things that hold them.
//
// awg's obfuscation parameters have no place in this URI shape, so an awg link imports as
// plain WireGuard; the Clash sub carries the amnezia-wg-option block for clients that
// support it.
func (s *SubService) genWireguardLink(inbound *model.Inbound, email string) string {
	var params []service.WgcClientParams
	var err error
	switch inbound.Protocol {
	case model.WireGuard:
		// The endpoint is the inbound's own address (node-aware): a
		// native WireGuard inbound can live on a node, where s.address
		// would name the panel and produce an undialable link — the
		// same trap genHysteriaLink fell into.
		params, err = service.RenderWireguardXrayParams(inbound, email, s.resolveInboundAddress(inbound))
	case model.WGC:
		params, err = s.wgcService.RenderClientParams(inbound, email, s.address)
	case model.AWG:
		var awgParams []service.AwgClientParams
		awgParams, err = s.awgService.RenderClientParams(inbound, email, s.address)
		for _, p := range awgParams {
			params = append(params, p.WgcClientParams)
		}
	default:
		return ""
	}
	if err != nil {
		logger.Error("SubService - wireguard RenderClientParams:", err)
		return ""
	}

	links := make([]string, 0, len(params))
	for _, p := range params {
		q := url.Values{}
		q.Set("publickey", p.PublicKey)
		if p.Address != "" {
			q.Set("address", p.Address)
		}
		if p.MTU > 0 {
			q.Set("mtu", strconv.Itoa(p.MTU))
		}
		if p.PreSharedKey != "" {
			q.Set("presharedkey", p.PreSharedKey)
		}
		u := url.URL{
			Scheme:   "wireguard",
			User:     url.User(p.PrivateKey),
			Host:     net.JoinHostPort(p.Host, strconv.Itoa(p.Port)),
			RawQuery: q.Encode(),
			Fragment: s.genRemark(inbound, email, p.Name),
		}
		links = append(links, u.String())
	}
	return strings.Join(links, "\n")
}

// protocolLabel is the human-facing name shown on a connection card.
func protocolLabel(p model.Protocol) string {
	switch p {
	case model.OPENVPN:
		return "OpenVPN"
	case model.L2TP:
		return "L2TP/IPsec"
	case model.PPTP:
		return "PPTP"
	case model.IKEV2:
		return "IKEv2"
	case model.OPENCONNECT:
		return "OpenConnect"
	case model.SSTP:
		return "SSTP"
	case model.MTPROTO:
		return "MTProto"
	case model.SSH:
		return "SSH"
	case model.ANYTLS:
		return "AnyTLS"
	case model.TUIC:
		return "TUIC"
	case model.MASQUE:
		return "MASQUE"
	case model.NAIVE:
		return "NaiveProxy"
	case model.Mieru:
		return "Mieru"
	case model.TrustTunnel:
		return "TrustTunnel"
	}
	return string(p)
}

// Protocol link generators are intentionally ordered as:
// vmess -> vless -> trojan -> shadowsocks -> hysteria.
func (s *SubService) genVmessLink(inbound *model.Inbound, email string) string {
	if inbound.Protocol != model.VMESS {
		return ""
	}
	address := s.resolveInboundAddress(inbound)
	obj := map[string]any{
		"v":    "2",
		"add":  address,
		"port": inbound.Port,
		"type": "none",
	}
	stream := unmarshalStreamSettings(inbound.StreamSettings)
	network, _ := stream["network"].(string)
	applyVmessNetworkParams(stream, network, obj)
	if finalmask, ok := stream["finalmask"].(map[string]any); ok {
		applyFinalMaskObj(finalmask, obj)
	}
	security, _ := stream["security"].(string)
	obj["tls"] = security
	if security == "tls" {
		applyVmessTLSParams(stream, obj)
	}

	clients, _ := s.inboundService.GetClients(inbound)
	clientIndex := findClientIndex(clients, email)
	if clientIndex < 0 {
		return ""
	}
	obj["id"] = clients[clientIndex].ID
	obj["scy"] = clients[clientIndex].Security

	// Hosts (1.1) take precedence over External Proxy: see sub/hosts.go.
	if hosts := s.enabledHosts(inbound.Id); len(hosts) > 0 {
		links := make([]string, 0, len(hosts))
		for _, h := range hosts {
			h = s.resolveHost(h, email)
			hostObj := make(map[string]any, len(obj)+4)
			for k, v := range obj {
				hostObj[k] = v
			}
			hostObj["add"] = s.hostAddress(h, inbound, email)
			hostObj["port"] = hostPort(h, inbound)
			applyHostObj(hostObj, h, security)
			hostObj["ps"] = s.genRemark(inbound, email, s.hostRemark(inbound, email, h))
			links = append(links, buildVmessLink(hostObj))
		}
		return strings.Join(links, "\n")
	}

	externalProxies, _ := stream["externalProxy"].([]any)

	if len(externalProxies) > 0 {
		return s.buildVmessExternalProxyLinks(externalProxies, obj, inbound, email)
	}

	obj["ps"] = s.genRemark(inbound, email, "")
	return buildVmessLink(obj)
}

func (s *SubService) genVlessLink(inbound *model.Inbound, email string) string {
	if inbound.Protocol != model.VLESS {
		return ""
	}
	address := s.resolveInboundAddress(inbound)
	stream := unmarshalStreamSettings(inbound.StreamSettings)
	clients, _ := s.inboundService.GetClients(inbound)
	clientIndex := findClientIndex(clients, email)
	if clientIndex < 0 {
		return ""
	}
	uuid := clients[clientIndex].ID
	port := inbound.Port
	streamNetwork, _ := stream["network"].(string)
	params := make(map[string]string)
	params["type"] = streamNetwork

	// Add encryption parameter for VLESS from inbound settings
	var settings map[string]any
	json.Unmarshal([]byte(inbound.Settings), &settings)
	if encryption, ok := settings["encryption"].(string); ok {
		params["encryption"] = encryption
	}

	applyShareNetworkParams(stream, streamNetwork, params)
	if finalmask, ok := stream["finalmask"].(map[string]any); ok {
		applyFinalMaskParams(finalmask, params)
	}
	security, _ := stream["security"].(string)
	switch security {
	case "tls":
		applyShareTLSParams(stream, params)
		if streamNetwork == "tcp" && len(clients[clientIndex].Flow) > 0 {
			params["flow"] = clients[clientIndex].Flow
		}
	case "reality":
		applyShareRealityParams(stream, params)
		if streamNetwork == "tcp" && len(clients[clientIndex].Flow) > 0 {
			params["flow"] = clients[clientIndex].Flow
		}
	default:
		params["security"] = "none"
	}

	// Hosts (1.1) take precedence over External Proxy: see sub/hosts.go.
	if hosts := s.enabledHosts(inbound.Id); len(hosts) > 0 {
		links := make([]string, 0, len(hosts))
		for _, h := range hosts {
			h = s.resolveHost(h, email)
			p := cloneStringMap(params)
			applyHostParams(p, h, security)
			link := fmt.Sprintf("vless://%s@%s", uuid, net.JoinHostPort(s.hostAddress(h, inbound, email), strconv.Itoa(hostPort(h, inbound))))
			links = append(links, buildLinkWithParams(link, p, s.genRemark(inbound, email, s.hostRemark(inbound, email, h))))
		}
		return strings.Join(links, "\n")
	}

	externalProxies, _ := stream["externalProxy"].([]any)

	if len(externalProxies) > 0 {
		return s.buildExternalProxyURLLinks(
			externalProxies,
			params,
			security,
			func(dest string, port int) string {
				return fmt.Sprintf("vless://%s@%s", uuid, net.JoinHostPort(dest, strconv.Itoa(port)))
			},
			func(ep map[string]any) string {
				return s.genRemark(inbound, email, epRemark(ep))
			},
		)
	}

	link := fmt.Sprintf("vless://%s@%s", uuid, net.JoinHostPort(address, strconv.Itoa(port)))
	return buildLinkWithParams(link, params, s.genRemark(inbound, email, ""))
}

func (s *SubService) genTrojanLink(inbound *model.Inbound, email string) string {
	if inbound.Protocol != model.Trojan {
		return ""
	}
	address := s.resolveInboundAddress(inbound)
	stream := unmarshalStreamSettings(inbound.StreamSettings)
	clients, _ := s.inboundService.GetClients(inbound)
	clientIndex := findClientIndex(clients, email)
	if clientIndex < 0 {
		return ""
	}
	password := clients[clientIndex].Password
	port := inbound.Port
	streamNetwork, _ := stream["network"].(string)
	params := make(map[string]string)
	params["type"] = streamNetwork

	applyShareNetworkParams(stream, streamNetwork, params)
	if finalmask, ok := stream["finalmask"].(map[string]any); ok {
		applyFinalMaskParams(finalmask, params)
	}
	// url.User pre-escapes, as in genAnytlsLink: a password holding '@',
	// ':' or '#' left raw makes the link unparseable (and the parse error
	// was ignored downstream, dereferencing a nil URL).
	userinfo := url.User(password).String()
	security, _ := stream["security"].(string)
	switch security {
	case "tls":
		applyShareTLSParams(stream, params)
		// The browser generator emits the client's flow for TLS+TCP too
		// (xtls-rprx-vision trojan); this one only did it for REALITY, so
		// subscription trojan links silently lost the flow.
		if streamNetwork == "tcp" && len(clients[clientIndex].Flow) > 0 {
			params["flow"] = clients[clientIndex].Flow
		}
	case "reality":
		applyShareRealityParams(stream, params)
		if streamNetwork == "tcp" && len(clients[clientIndex].Flow) > 0 {
			params["flow"] = clients[clientIndex].Flow
		}
	default:
		params["security"] = "none"
	}

	if hosts := s.enabledHosts(inbound.Id); len(hosts) > 0 {
		links := make([]string, 0, len(hosts))
		for _, h := range hosts {
			h = s.resolveHost(h, email)
			p := cloneStringMap(params)
			applyHostParams(p, h, security)
			link := fmt.Sprintf("trojan://%s@%s", userinfo, net.JoinHostPort(s.hostAddress(h, inbound, email), strconv.Itoa(hostPort(h, inbound))))
			links = append(links, buildLinkWithParams(link, p, s.genRemark(inbound, email, s.hostRemark(inbound, email, h))))
		}
		return strings.Join(links, "\n")
	}

	externalProxies, _ := stream["externalProxy"].([]any)

	if len(externalProxies) > 0 {
		return s.buildExternalProxyURLLinks(
			externalProxies,
			params,
			security,
			func(dest string, port int) string {
				return fmt.Sprintf("trojan://%s@%s", userinfo, net.JoinHostPort(dest, strconv.Itoa(port)))
			},
			func(ep map[string]any) string {
				return s.genRemark(inbound, email, epRemark(ep))
			},
		)
	}

	link := fmt.Sprintf("trojan://%s@%s", userinfo, net.JoinHostPort(address, strconv.Itoa(port)))
	return buildLinkWithParams(link, params, s.genRemark(inbound, email, ""))
}

func (s *SubService) genShadowsocksLink(inbound *model.Inbound, email string) string {
	if inbound.Protocol != model.Shadowsocks {
		return ""
	}
	address := s.resolveInboundAddress(inbound)
	stream := unmarshalStreamSettings(inbound.StreamSettings)
	clients, _ := s.inboundService.GetClients(inbound)

	var settings map[string]any
	json.Unmarshal([]byte(inbound.Settings), &settings)
	inboundPassword, _ := settings["password"].(string)
	method, _ := settings["method"].(string)
	clientIndex := findClientIndex(clients, email)
	if clientIndex < 0 {
		return ""
	}
	streamNetwork, _ := stream["network"].(string)
	params := make(map[string]string)
	params["type"] = streamNetwork

	applyShareNetworkParams(stream, streamNetwork, params)
	if finalmask, ok := stream["finalmask"].(map[string]any); ok {
		applyFinalMaskParams(finalmask, params)
	}

	security, _ := stream["security"].(string)
	if security == "tls" {
		applyShareTLSParams(stream, params)
	}

	encPart := fmt.Sprintf("%s:%s", method, clients[clientIndex].Password)
	// method can be empty (a settings blob without one): method[0] panicked.
	if len(method) > 0 && method[0] == '2' {
		encPart = fmt.Sprintf("%s:%s:%s", method, inboundPassword, clients[clientIndex].Password)
	}
	// SIP002 userinfo is base64url without padding; StdEncoding's '+'/'/'
	// are not valid raw in a URL authority and broke strict parsers.
	encB64 := base64.RawURLEncoding.EncodeToString([]byte(encPart))

	if hosts := s.enabledHosts(inbound.Id); len(hosts) > 0 {
		links := make([]string, 0, len(hosts))
		for _, h := range hosts {
			h = s.resolveHost(h, email)
			p := cloneStringMap(params)
			applyHostParams(p, h, security)
			link := fmt.Sprintf("ss://%s@%s", encB64, net.JoinHostPort(s.hostAddress(h, inbound, email), strconv.Itoa(hostPort(h, inbound))))
			links = append(links, buildLinkWithParams(link, p, s.genRemark(inbound, email, s.hostRemark(inbound, email, h))))
		}
		return strings.Join(links, "\n")
	}

	externalProxies, _ := stream["externalProxy"].([]any)

	if len(externalProxies) > 0 {
		proxyParams := cloneStringMap(params)
		proxyParams["security"] = security
		return s.buildExternalProxyURLLinks(
			externalProxies,
			proxyParams,
			security,
			func(dest string, port int) string {
				return fmt.Sprintf("ss://%s@%s", encB64, net.JoinHostPort(dest, strconv.Itoa(port)))
			},
			func(ep map[string]any) string {
				return s.genRemark(inbound, email, epRemark(ep))
			},
		)
	}

	link := fmt.Sprintf("ss://%s@%s", encB64, net.JoinHostPort(address, strconv.Itoa(inbound.Port)))
	return buildLinkWithParams(link, params, s.genRemark(inbound, email, ""))
}

// genShadowTlsLink emits the v2rayNG-style shadow-tls link: an ss://
// SIP002 link whose plugin is shadow-tls and whose plugin-opts carry
// the camouflage host, the client's OWN shadowtls password and the
// version. The SS half (method:password userinfo) is the client's
// detour credential, exactly as in genShadowsocksLink; clients
// without the plugin (or without shadow-tls support) cannot use it —
// the sing-box subscription is the full-fidelity delivery.
func (s *SubService) genShadowTlsLink(inbound *model.Inbound, email string) string {
	if inbound.Protocol != model.ShadowTLS {
		return ""
	}
	address := s.resolveInboundAddress(inbound)
	clients, _ := s.inboundService.GetClients(inbound)
	var settings map[string]any
	json.Unmarshal([]byte(inbound.Settings), &settings)
	method, _ := settings["method"].(string)
	hsServer, _ := settings["handshakeServer"].(string)
	hsPort, _ := settings["handshakePort"].(float64)
	clientIndex := findClientIndex(clients, email)
	if clientIndex < 0 || method == "" {
		return ""
	}
	client := clients[clientIndex]
	if client.ShadowTlsPassword == "" {
		return ""
	}
	encPart := fmt.Sprintf("%s:%s", method, client.Password)
	if len(method) > 0 && method[0] == '2' {
		if dp, _ := settings["detourPassword"].(string); dp != "" {
			encPart = fmt.Sprintf("%s:%s:%s", method, dp, client.Password)
		}
	}
	encB64 := base64.RawURLEncoding.EncodeToString([]byte(encPart))
	pluginOpts := fmt.Sprintf("host=%s;password=%s;version=3", hsServer, client.ShadowTlsPassword)
	if hsPort > 0 && int(hsPort) != 443 {
		pluginOpts = fmt.Sprintf("host=%s:%d;password=%s;version=3", hsServer, int(hsPort), client.ShadowTlsPassword)
	}
	params := map[string]string{"plugin": "shadow-tls", "plugin-opts": pluginOpts}

	if hosts := s.enabledHosts(inbound.Id); len(hosts) > 0 {
		links := make([]string, 0, len(hosts))
		for _, h := range hosts {
			h = s.resolveHost(h, email)
			link := fmt.Sprintf("ss://%s@%s", encB64, net.JoinHostPort(s.hostAddress(h, inbound, email), strconv.Itoa(hostPort(h, inbound))))
			links = append(links, buildLinkWithParams(link, params, s.genRemark(inbound, email, s.hostRemark(inbound, email, h))))
		}
		return strings.Join(links, "\n")
	}
	link := fmt.Sprintf("ss://%s@%s", encB64, net.JoinHostPort(address, strconv.Itoa(inbound.Port)))
	return buildLinkWithParams(link, params, s.genRemark(inbound, email, ""))
}

func (s *SubService) genHysteriaLink(inbound *model.Inbound, email string) string {
	if !model.IsHysteria(inbound.Protocol) {
		return ""
	}
	var stream map[string]any
	json.Unmarshal([]byte(inbound.StreamSettings), &stream)
	clients, _ := s.inboundService.GetClients(inbound)
	clientIndex := -1
	for i, client := range clients {
		if client.Email == email {
			clientIndex = i
			break
		}
	}
	if clientIndex < 0 {
		return ""
	}
	auth := clients[clientIndex].Auth
	params := make(map[string]string)

	params["security"] = "tls"
	tlsSetting, _ := stream["tlsSettings"].(map[string]any)
	alpns, _ := tlsSetting["alpn"].([]any)
	var alpn []string
	for _, a := range alpns {
		if s, ok := a.(string); ok {
			alpn = append(alpn, s)
		}
	}
	if len(alpn) > 0 {
		params["alpn"] = strings.Join(alpn, ",")
	}
	if sniValue, ok := searchKey(tlsSetting, "serverName"); ok {
		params["sni"], _ = sniValue.(string)
	}

	tlsSettings, _ := searchKey(tlsSetting, "settings")
	if tlsSetting != nil {
		if fpValue, ok := searchKey(tlsSettings, "fingerprint"); ok {
			params["fp"], _ = fpValue.(string)
		}
		if insecure, ok := searchKey(tlsSettings, "allowInsecure"); ok {
			if insecureBool, ok := insecure.(bool); ok && insecureBool {
				params["insecure"] = "1"
			}
		}
	}
	// A panel-generated self-signed cert needs the skip-verification
	// flag for the same reason as in applySelfSignedTLSParams; the
	// hysteria2 importers read it as `allowInsecure` here.
	if selfSigned, _ := tlsSelfSigned(tlsSetting); selfSigned {
		params["allowInsecure"] = "1"
	}

	// salamander/gecko obfs (Hysteria2). The panel-side link generator
	// already emits these; keep the subscription output in sync so a
	// client has the obfs password to match the server. The hysteria2
	// URI scheme carries only the obfs type + password; gecko's packet
	// sizes ride the sing-box/Clash formats, and clients fall back to
	// their own defaults from the bare link.
	if finalmask, ok := stream["finalmask"].(map[string]any); ok {
		applyFinalMaskParams(finalmask, params)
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
					params["obfs"] = maskType
					params["obfs-password"] = pw
					break
				}
			}
		}
	}

	// Port hopping (1.9): every fan-out below builds from `params`, so
	// setting mport here covers hosts and external proxies too.
	if hop, ok := inboundHop(inbound); ok {
		params["mport"] = hop.colon()
	}

	var settings map[string]any
	json.Unmarshal([]byte(inbound.Settings), &settings)
	version, _ := settings["version"].(float64)
	protocol := "hysteria2"
	if int(version) == 1 {
		protocol = "hysteria"
	}

	// Hosts (1.1) take precedence over External Proxy: one link per host,
	// with the host's SNI/ALPN/fingerprint/insecure folded into the params
	// hysteria links actually carry.
	if hosts := s.enabledHosts(inbound.Id); len(hosts) > 0 {
		links := make([]string, 0, len(hosts))
		for _, h := range hosts {
			h = s.resolveHost(h, email)
			p := cloneStringMap(params)
			if h.SNI != "" {
				p["sni"] = h.SNI
			}
			if h.ALPN != "" {
				p["alpn"] = h.ALPN
			}
			if h.Fingerprint != "" {
				p["fp"] = h.Fingerprint
			}
			if h.AllowInsecure {
				p["insecure"] = "1"
			}
			if h.PinnedCert != "" {
				p["pinnedPeerCertSha256"] = h.PinnedCert
			}
			u := &url.URL{
				Scheme:   protocol,
				User:     url.User(auth),
				Host:     net.JoinHostPort(s.hostAddress(h, inbound, email), strconv.Itoa(hostPort(h, inbound))),
				Fragment: s.genRemark(inbound, email, s.hostRemark(inbound, email, h)),
			}
			q := u.Query()
			for k, v := range p {
				q.Add(k, v)
			}
			u.RawQuery = q.Encode()
			links = append(links, u.String())
		}
		return strings.Join(links, "\n")
	}

	// Fan out one link per External Proxy entry if any. Previously this
	// generator ignored `externalProxy` entirely, so the link kept the
	// server's own IP/port even when the admin configured an alternate
	// endpoint (e.g. a CDN hostname + port that forwards to the node).
	// Matches the behaviour of genVlessLink / genTrojanLink / ….
	externalProxies, _ := stream["externalProxy"].([]any)
	if len(externalProxies) > 0 {
		links := make([]string, 0, len(externalProxies))
		for _, externalProxy := range externalProxies {
			ep, ok := externalProxy.(map[string]any)
			if !ok {
				continue
			}
			dest, _ := ep["dest"].(string)
			portF, okPort := ep["port"].(float64)
			if dest == "" || !okPort {
				continue
			}
			epRemark, _ := ep["remark"].(string)

			// Build via url.URL with an escaped userinfo: the raw auth
			// string interpolated into a URL made url.Parse fail on
			// '@'/':'/'#' in it, and the ignored error left u nil.
			u := &url.URL{
				Scheme:   protocol,
				User:     url.User(auth),
				Host:     net.JoinHostPort(dest, strconv.Itoa(int(portF))),
				Fragment: s.genRemark(inbound, email, epRemark),
			}
			q := u.Query()
			for k, v := range params {
				q.Add(k, v)
			}
			u.RawQuery = q.Encode()
			links = append(links, u.String())
		}
		return strings.Join(links, "\n")
	}

	// No external proxy configured — fall back to the inbound's own
	// address, resolved node-aware like every other generator
	// (resolveInboundAddress). This used the request host (s.address)
	// before, which for a NODE inbound is the PANEL's address: the
	// link pointed at a server that does not serve the inbound, and
	// all three Hy2 variants of a node inbound were undialable.
	u := &url.URL{
		Scheme:   protocol,
		User:     url.User(auth),
		Host:     net.JoinHostPort(s.resolveInboundAddress(inbound), strconv.Itoa(inbound.Port)),
		Fragment: s.genRemark(inbound, email, ""),
	}
	q := u.Query()
	for k, v := range params {
		q.Add(k, v)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// genAnytlsLink emits `anytls://<password>@host:port?<stream params>#<remark>`, the URI
// sing-box, mihomo and the NekoBox family import.
//
// AnyTLS rides Xray's ordinary transport layer, so its query parameters are exactly the
// ones genTrojanLink emits and the External Proxy fan-out behaves identically.
//
// A REALITY inbound still renders `security=reality` here even though mihomo refuses
// that combination outright: the link describes what the server actually runs, and one
// that quietly claimed plain TLS would fail in the handshake with nothing to go on.
func (s *SubService) genAnytlsLink(inbound *model.Inbound, email string) string {
	if inbound.Protocol != model.ANYTLS {
		return ""
	}
	clients, _ := s.inboundService.GetClients(inbound)
	clientIndex := findClientIndex(clients, email)
	if clientIndex < 0 {
		return ""
	}
	address := s.resolveInboundAddress(inbound)
	stream := unmarshalStreamSettings(inbound.StreamSettings)
	// url.User pre-escapes, so a hand-typed password holding a '@' or a ':' still
	// parses. Left raw it would make url.Parse fail, and every caller here ignores
	// that error and dereferences the nil URL.
	userinfo := url.User(clients[clientIndex].Password).String()
	streamNetwork, _ := stream["network"].(string)
	params := make(map[string]string)
	params["type"] = streamNetwork

	applyShareNetworkParams(stream, streamNetwork, params)
	if finalmask, ok := stream["finalmask"].(map[string]any); ok {
		applyFinalMaskParams(finalmask, params)
	}
	security, _ := stream["security"].(string)
	switch security {
	case "tls":
		applyShareTLSParams(stream, params)
	case "reality":
		applyShareRealityParams(stream, params)
	default:
		params["security"] = "none"
	}

	if hosts := s.enabledHosts(inbound.Id); len(hosts) > 0 {
		links := make([]string, 0, len(hosts))
		for _, h := range hosts {
			h = s.resolveHost(h, email)
			p := cloneStringMap(params)
			applyHostParams(p, h, security)
			link := fmt.Sprintf("anytls://%s@%s", userinfo, net.JoinHostPort(s.hostAddress(h, inbound, email), strconv.Itoa(hostPort(h, inbound))))
			links = append(links, buildLinkWithParams(link, p, s.genRemark(inbound, email, s.hostRemark(inbound, email, h))))
		}
		return strings.Join(links, "\n")
	}

	externalProxies, _ := stream["externalProxy"].([]any)
	if len(externalProxies) > 0 {
		return s.buildExternalProxyURLLinks(
			externalProxies,
			params,
			security,
			func(dest string, port int) string {
				return fmt.Sprintf("anytls://%s@%s", userinfo, net.JoinHostPort(dest, strconv.Itoa(port)))
			},
			func(ep map[string]any) string {
				return s.genRemark(inbound, email, epRemark(ep))
			},
		)
	}

	link := fmt.Sprintf("anytls://%s@%s", userinfo, net.JoinHostPort(address, strconv.Itoa(inbound.Port)))
	return buildLinkWithParams(link, params, s.genRemark(inbound, email, ""))
}

// genTuicLink emits `tuic://<uuid>:<password>@host:port?...#<remark>`, the URI v2rayN,
// NekoBox and the Rust tuic-client family import.
//
// `alpn=h3` is NOT decoration. The server pins h3, while sing-box, mihomo AND
// tuic-client all default to an EMPTY ALPN list, so a link without it fails the
// handshake with nothing but "tls: no application protocol" to go on.
func (s *SubService) genTuicLink(inbound *model.Inbound, email string) string {
	if inbound.Protocol != model.TUIC {
		return ""
	}
	clients, _ := s.inboundService.GetClients(inbound)
	clientIndex := findClientIndex(clients, email)
	if clientIndex < 0 {
		return ""
	}
	client := clients[clientIndex]
	stream := unmarshalStreamSettings(inbound.StreamSettings)

	var settings map[string]any
	json.Unmarshal([]byte(inbound.Settings), &settings)

	params := map[string]string{
		"alpn":           "h3",
		"udp_relay_mode": "native",
	}
	congestion, _ := settings["congestionControl"].(string)
	if congestion == "" {
		congestion = "cubic"
	}
	params["congestion_control"] = congestion
	applyFixedTLSParams(stream, params)

	userinfo := url.UserPassword(client.ID, client.Password).String()
	return s.buildEndpointLinks(inbound, email, stream, params, func(dest string, port int) string {
		return fmt.Sprintf("tuic://%s@%s", userinfo, net.JoinHostPort(dest, strconv.Itoa(port)))
	})
}

// genMasqueLink emits `masque://<email>:<password>@host:port?security=tls&...#<remark>`,
// the share link Xray's own MASQUE outbound imports (the same shape Rebecca
// emits, and the one subJsonService's masque outbound is built from).
//
// The userinfo is not decorative: the username half is the account's EMAIL,
// because that is the name the server matches the client's HTTP Basic user
// against — a link carrying anything else (an id, a uuid) authenticates as
// a user the server has never heard of and gets a 401.
//
// `path` must be the server's masqueSettings.path byte for byte: the core
// answers 404 for any other path, so the link reads it out of the stored
// stream rather than restating the default here. `security=tls` is stated
// even though MASQUE has no other mode, because the importers that parse
// this scheme key the TLS block off it. ALPN is emitted only when the
// inbound's TLS block names one: absent ALPN means HTTP/3 on both sides,
// which is the core's default, while an explicit list is what tells a
// client the server also (or only) speaks HTTP/2.
//
// The JS twin is genMasqueLink in web/assets/js/model/inbound.js; keep the
// parameter set in step.
func (s *SubService) genMasqueLink(inbound *model.Inbound, email string) string {
	if inbound.Protocol != model.MASQUE {
		return ""
	}
	clients, _ := s.inboundService.GetClients(inbound)
	clientIndex := findClientIndex(clients, email)
	if clientIndex < 0 {
		return ""
	}
	client := clients[clientIndex]
	stream := unmarshalStreamSettings(inbound.StreamSettings)

	params := map[string]string{"security": "tls"}
	applyFixedTLSParams(stream, params)
	if tlsSetting, _ := stream["tlsSettings"].(map[string]any); tlsSetting != nil {
		if alpn, _ := tlsSetting["alpn"].([]any); len(alpn) > 0 {
			parts := make([]string, 0, len(alpn))
			for _, a := range alpn {
				if v, _ := a.(string); v != "" {
					parts = append(parts, v)
				}
			}
			if len(parts) > 0 {
				params["alpn"] = strings.Join(parts, ",")
			}
		}
	}
	path := ""
	if masqueSetting, _ := stream["masqueSettings"].(map[string]any); masqueSetting != nil {
		path, _ = masqueSetting["path"].(string)
	}
	if strings.TrimSpace(path) == "" {
		path = service.MasqueDefaultPath
	}
	params["path"] = path

	userinfo := url.UserPassword(email, client.Password).String()
	return s.buildEndpointLinks(inbound, email, stream, params, func(dest string, port int) string {
		return fmt.Sprintf("masque://%s@%s", userinfo, net.JoinHostPort(dest, strconv.Itoa(port)))
	})
}

// genMieruLink emits the official mieru client's mierus:// link: the
// account's email is the mita user name, its password the credential, and
// the port + wire protocol ride the query — the form `mieru explain
// config` decodes back into a client profile (proven against mita
// 3.40.0 in the phase-2.10 battery). A tcp+udp inbound advertises TCP:
// the profile's first binding is dialed first and TCP always exists on
// such an inbound. The JS twin is genMieruLink in
// web/assets/js/model/inbound.js; keep the pair in step.
func (s *SubService) genMieruLink(inbound *model.Inbound, email string) string {
	if inbound.Protocol != model.Mieru {
		return ""
	}
	clients, _ := s.inboundService.GetClients(inbound)
	clientIndex := findClientIndex(clients, email)
	if clientIndex < 0 {
		return ""
	}
	client := clients[clientIndex]
	if client.Password == "" {
		return ""
	}
	var settings map[string]any
	json.Unmarshal([]byte(inbound.Settings), &settings)
	transport, _ := settings["transport"].(string)
	protocol := "TCP"
	if strings.EqualFold(transport, "udp") {
		protocol = "UDP"
	}
	params := map[string]string{"profile": "default", "protocol": protocol}
	userinfo := url.UserPassword(email, client.Password).String()
	stream := unmarshalStreamSettings(inbound.StreamSettings)
	return s.buildEndpointLinks(inbound, email, stream, params, func(dest string, port int) string {
		return fmt.Sprintf("mierus://%s@%s?port=%d", userinfo, dest, port)
	})
}

// genTrustTunnelLink emits the client's tt:// deep link, built by the
// service layer (web/service/trusttunnel.go BuildTrustTunnelLink) from
// the inbound's fields — hostname, the account's email + password, the
// dial address and the inbound's persisted endpoint certificate, which
// the link pins as raw DER. The construction is byte-for-byte the
// endpoint's own export format (pinned against the pinned binary's
// reference encoder in the service tests). A tt:// link cannot ride
// buildEndpointLinks: its payload IS the query string, so the shared
// params/fragment machinery would corrupt it — the remark travels in
// the format's own name field instead. There is no JS twin: the
// certificate lives server-side in the daemon's workdir, so the panel
// UI cannot construct this link; the subscription is its delivery.
func (s *SubService) genTrustTunnelLink(inbound *model.Inbound, email string) string {
	if inbound.Protocol != model.TrustTunnel {
		return ""
	}
	clients, _ := s.inboundService.GetClients(inbound)
	clientIndex := findClientIndex(clients, email)
	if clientIndex < 0 {
		return ""
	}
	client := clients[clientIndex]
	if client.Password == "" {
		return ""
	}
	link, err := service.TrustTunnelClientLink(inbound, s.resolveInboundAddress(inbound), inbound.Port, email, client.Password, s.genRemark(inbound, email, ""))
	if err != nil {
		return ""
	}
	return link
}

// genNaiveLink emits `naive+https://<username>:<password>@host:port#<remark>`, the
// `--proxy=` string naiveproxy itself takes, prefixed the way NekoBox/NekoRay import it.
//
// naive authenticates with a single `Proxy-Authorization: Basic` header, and the
// username half is the account's `username` when it has one and its EMAIL when it does
// not, matching the core's Validator. url.UserPassword escapes the '@' an email brings,
// without which the URI has two of them and every parser splits it in the wrong place.
//
// The JS twin is genNaiveLink in web/assets/js/model/inbound.js and the two must agree
// byte for byte; TestGenNaiveLinkParity pins it.
//
// The scheme follows the inbound's `network`: tcp is HTTP/2 over TLS, udp is HTTP/3
// over QUIC. An inbound serving both advertises https, which every naive client speaks;
// quic-only is the one case that has to say so.
func (s *SubService) genNaiveLink(inbound *model.Inbound, email string) string {
	if inbound.Protocol != model.NAIVE {
		return ""
	}
	clients, _ := s.inboundService.GetClients(inbound)
	clientIndex := findClientIndex(clients, email)
	if clientIndex < 0 {
		return ""
	}
	stream := unmarshalStreamSettings(inbound.StreamSettings)

	var settings map[string]any
	json.Unmarshal([]byte(inbound.Settings), &settings)
	scheme := "naive+https"
	if network, _ := settings["network"].(string); strings.TrimSpace(network) == "udp" {
		scheme = "naive+quic"
	}

	params := make(map[string]string)
	applyFixedTLSParams(stream, params)

	username := clients[clientIndex].Username
	if username == "" {
		username = email
	}
	userinfo := url.UserPassword(username, clients[clientIndex].Password).String()
	return s.buildEndpointLinks(inbound, email, stream, params, func(dest string, port int) string {
		return fmt.Sprintf("%s://%s@%s", scheme, userinfo, net.JoinHostPort(dest, strconv.Itoa(port)))
	})
}

// applyFixedTLSParams fills in `sni` for the protocols whose TLS is not optional (tuic,
// naive, masque). It deliberately does not emit `security=tls`: there is no other mode
// for these.
//
// The skip-verification parameter below is keyed to the certificate, not to a
// settings flag, and the distinction is the whole point. The settings flag
// (tlsSettings.settings.allowInsecure) genuinely cannot be used: the panel's
// JS model rebuilds TlsStreamSettings.Settings from only `fingerprint` and
// `echConfigList`, so the flag is dropped from any inbound the panel loads
// and saves, and the core hard-errors on it in an inbound's stream settings
// besides. But `allowInsecure` in a SHARE LINK is a different thing entirely
// — a client-side import parameter consumed by the subscriber's app, never
// fed back into any core — and whether it belongs there is a fact about the
// inbound's certificate: when the cert is the panel-generated self-signed
// one (see streamkeys.go), no stock client can verify it, and a link
// without the flag dies in the handshake. When the cert is genuine (or
// cannot be determined) no flag is emitted, exactly as before.
func applyFixedTLSParams(stream map[string]any, params map[string]string) {
	tlsSetting, _ := stream["tlsSettings"].(map[string]any)
	if tlsSetting == nil {
		return
	}
	if sniValue, ok := searchKey(tlsSetting, "serverName"); ok {
		if sni, _ := sniValue.(string); sni != "" {
			params["sni"] = sni
		}
	}
	if selfSigned, _ := tlsSelfSigned(tlsSetting); selfSigned {
		params["allowInsecure"] = "1"
	}
}

// buildEndpointLinks emits one link per External Proxy entry, or a single link for the
// inbound's own address when none is configured, carrying the same query parameters on
// each.
//
// This is deliberately not buildExternalProxyURLLinks. That helper rewrites `security`
// from the entry's forceTls and strips alpn/sni/fp when an entry says "none". TUIC and
// naive have no plaintext mode to force, so honouring forceTls there would drop the
// mandatory alpn=h3 and hand out a link that cannot connect.
func (s *SubService) buildEndpointLinks(
	inbound *model.Inbound,
	email string,
	stream map[string]any,
	params map[string]string,
	makeLink func(dest string, port int) string,
) string {
	// Hosts (1.1) take precedence over External Proxy. TUIC/naive TLS is
	// mandatory, so a host "none" security cannot be honoured here; the
	// address/port/SNI/ALPN/fingerprint overrides still apply.
	if hosts := s.enabledHosts(inbound.Id); len(hosts) > 0 {
		links := make([]string, 0, len(hosts))
		for _, h := range hosts {
			h = s.resolveHost(h, email)
			p := cloneStringMap(params)
			if h.SNI != "" {
				p["sni"] = h.SNI
			}
			if h.ALPN != "" {
				p["alpn"] = h.ALPN
			}
			if h.Fingerprint != "" {
				p["fp"] = h.Fingerprint
			}
			if h.PinnedCert != "" {
				p["pinnedPeerCertSha256"] = h.PinnedCert
			}
			links = append(links, buildLinkWithParams(
				makeLink(s.hostAddress(h, inbound, email), hostPort(h, inbound)),
				p,
				s.genRemark(inbound, email, s.hostRemark(inbound, email, h)),
			))
		}
		return strings.Join(links, "\n")
	}
	externalProxies, _ := stream["externalProxy"].([]any)
	if len(externalProxies) == 0 {
		return buildLinkWithParams(
			makeLink(s.resolveInboundAddress(inbound), inbound.Port),
			params,
			s.genRemark(inbound, email, ""),
		)
	}

	links := make([]string, 0, len(externalProxies))
	for _, externalProxy := range externalProxies {
		ep, ok := externalProxy.(map[string]any)
		if !ok {
			continue
		}
		dest, _ := ep["dest"].(string)
		port, okPort := ep["port"].(float64)
		if dest == "" || !okPort {
			continue
		}
		remark := epRemark(ep)
		links = append(links, buildLinkWithParams(
			makeLink(dest, int(port)),
			params,
			s.genRemark(inbound, email, remark),
		))
	}
	return strings.Join(links, "\n")
}

func (s *SubService) resolveInboundAddress(inbound *model.Inbound) string {
	if inbound.Listen == "" || inbound.Listen == "0.0.0.0" || inbound.Listen == "::" || inbound.Listen == "::0" {
		// The default address. For a NODE inbound (nodes, node-plan.md) the
		// default is the NODE's host, not this panel's address: the inbound
		// runs on the node, so a link carrying the panel's address would
		// point at a server that does not serve it. This replaces ONLY the
		// default — externalProxy entries are handled by the link generators
		// before they ever consult this function, so their precedence over
		// the default is preserved exactly. A missing or disabled node row
		// falls back to the panel address, today's behaviour.
		if inbound.NodeId != 0 {
			var node model.Node
			if err := database.GetDB().Model(model.Node{}).First(&node, inbound.NodeId).Error; err == nil && node.Enable && node.Host != "" {
				return node.Host
			}
		}
		return s.address
	}
	return inbound.Listen
}

func findClientIndex(clients []model.Client, email string) int {
	for i, client := range clients {
		if client.Email == email {
			return i
		}
	}
	return -1
}

func unmarshalStreamSettings(streamSettings string) map[string]any {
	var stream map[string]any
	json.Unmarshal([]byte(streamSettings), &stream)
	return stream
}

func applyPathAndHostParams(settings map[string]any, params map[string]string) {
	if p, ok := settings["path"].(string); ok {
		params["path"] = p
	}
	if host, ok := settings["host"].(string); ok && len(host) > 0 {
		params["host"] = host
	} else {
		headers, _ := settings["headers"].(map[string]any)
		params["host"] = searchHost(headers)
	}
}

func applyPathAndHostObj(settings map[string]any, obj map[string]any) {
	if p, ok := settings["path"].(string); ok {
		obj["path"] = p
	}
	if host, ok := settings["host"].(string); ok && len(host) > 0 {
		obj["host"] = host
	} else {
		headers, _ := settings["headers"].(map[string]any)
		obj["host"] = searchHost(headers)
	}
}

func applyShareNetworkParams(stream map[string]any, streamNetwork string, params map[string]string) {
	switch streamNetwork {
	case "tcp":
		tcp, _ := stream["tcpSettings"].(map[string]any)
		header, _ := tcp["header"].(map[string]any)
		typeStr, _ := header["type"].(string)
		if typeStr == "http" {
			request, _ := header["request"].(map[string]any)
			requestPath, _ := request["path"].([]any)
			if len(requestPath) > 0 {
				params["path"], _ = requestPath[0].(string)
			}
			headers, _ := request["headers"].(map[string]any)
			params["host"] = searchHost(headers)
			params["headerType"] = "http"
		}
	case "kcp":
		applyKcpShareParams(stream, params)
	case "ws":
		ws, _ := stream["wsSettings"].(map[string]any)
		applyPathAndHostParams(ws, params)
	case "grpc":
		grpc, _ := stream["grpcSettings"].(map[string]any)
		params["serviceName"], _ = grpc["serviceName"].(string)
		params["authority"], _ = grpc["authority"].(string)
		if multiMode, _ := grpc["multiMode"].(bool); multiMode {
			params["mode"] = "multi"
		}
	case "httpupgrade":
		httpupgrade, _ := stream["httpupgradeSettings"].(map[string]any)
		applyPathAndHostParams(httpupgrade, params)
	case "quic":
		// Sidecar transport (phase 2.5): the classic QUIC link params.
		quic, _ := stream["quicSettings"].(map[string]any)
		if quic != nil {
			if sec, _ := quic["security"].(string); sec != "" {
				params["quicSecurity"] = sec
			}
			if key, _ := quic["key"].(string); key != "" {
				params["key"] = key
			}
			if header, _ := quic["header"].(map[string]any); header != nil {
				if ht, _ := header["type"].(string); ht != "" {
					params["headerType"] = ht
				}
			}
		}
	case "http":
		// Sidecar transport (phase 2.5): host/path ride the link; the
		// host list joins with commas, the shape link parsers expect.
		hs, _ := stream["httpSettings"].(map[string]any)
		if hs != nil {
			if p, _ := hs["path"].(string); p != "" {
				params["path"] = p
			}
			switch hv := hs["host"].(type) {
			case []any:
				hosts := make([]string, 0, len(hv))
				for _, e := range hv {
					if s, ok := e.(string); ok && s != "" {
						hosts = append(hosts, s)
					}
				}
				if len(hosts) > 0 {
					params["host"] = strings.Join(hosts, ",")
				}
			case string:
				if hv != "" {
					params["host"] = hv
				}
			}
		}
	case "xhttp":
		xhttp, _ := stream["xhttpSettings"].(map[string]any)
		applyPathAndHostParams(xhttp, params)
		params["mode"], _ = xhttp["mode"].(string)
		applyXhttpShareParams(xhttp, params)
	}
}

// applyXhttpShareObj is the VMess variant of applyXhttpShareParams: VMess
// links are a base64-encoded JSON object, so the fields go straight into that
// JSON instead of into a query string.
func applyXhttpShareObj(xhttp map[string]any, obj map[string]any) {
	for field, value := range collectXhttpShareFields(xhttp) {
		if field == "xPaddingBytes" {
			// The padding range has always ridden along under the flat
			// sing-box style name here; keep it so clients already in the
			// field keep reading it.
			obj["x_padding_bytes"] = value
			continue
		}
		obj[field] = value
	}
}

func applyVmessNetworkParams(stream map[string]any, network string, obj map[string]any) {
	obj["net"] = network
	switch network {
	case "tcp":
		tcp, _ := stream["tcpSettings"].(map[string]any)
		header, _ := tcp["header"].(map[string]any)
		typeStr, _ := header["type"].(string)
		obj["type"] = typeStr
		if typeStr == "http" {
			request, _ := header["request"].(map[string]any)
			requestPath, _ := request["path"].([]any)
			if len(requestPath) > 0 {
				obj["path"], _ = requestPath[0].(string)
			}
			headers, _ := request["headers"].(map[string]any)
			obj["host"] = searchHost(headers)
		}
	case "kcp":
		applyKcpShareObj(stream, obj)
	case "ws":
		ws, _ := stream["wsSettings"].(map[string]any)
		applyPathAndHostObj(ws, obj)
	case "grpc":
		grpc, _ := stream["grpcSettings"].(map[string]any)
		obj["path"], _ = grpc["serviceName"].(string)
		obj["authority"], _ = grpc["authority"].(string)
		if multiMode, _ := grpc["multiMode"].(bool); multiMode {
			obj["type"] = "multi"
		}
	case "httpupgrade":
		httpupgrade, _ := stream["httpupgradeSettings"].(map[string]any)
		applyPathAndHostObj(httpupgrade, obj)
	case "quic":
		// VMess has no QUIC expression in the classic link object; the
		// network name in obj["net"] is the whole statement (clients
		// that cannot speak it ignore the entry). Nothing else to add.
	case "http":
		hs, _ := stream["httpSettings"].(map[string]any)
		if hs != nil {
			if p, _ := hs["path"].(string); p != "" {
				obj["path"] = p
			}
			switch hv := hs["host"].(type) {
			case []any:
				hosts := make([]string, 0, len(hv))
				for _, e := range hv {
					if s, ok := e.(string); ok && s != "" {
						hosts = append(hosts, s)
					}
				}
				if len(hosts) > 0 {
					obj["host"] = strings.Join(hosts, ",")
				}
			case string:
				obj["host"] = hv
			}
		}
	case "xhttp":
		xhttp, _ := stream["xhttpSettings"].(map[string]any)
		applyPathAndHostObj(xhttp, obj)
		mode, _ := xhttp["mode"].(string)
		obj["mode"] = mode
		// The mode goes out under both names on purpose. This generator has
		// always written it as `mode` (which is also the only name our own
		// vmess importer, Outbound.fromVmessLink, reads), while the panel's
		// copy-link button has always written it as `type` (where v2rayN-family
		// clients read the per-network sub-type). Emitting both is the union of
		// the two shipped behaviours, so the two links finally agree without
		// regressing either client. Left as "none" when the blob carries no
		// mode at all, so a mode-less inbound keeps the link it had.
		if mode != "" {
			obj["type"] = mode
		}
		applyXhttpShareObj(xhttp, obj)
	}
}

func applyShareTLSParams(stream map[string]any, params map[string]string) {
	params["security"] = "tls"
	tlsSetting, _ := stream["tlsSettings"].(map[string]any)
	alpns, _ := tlsSetting["alpn"].([]any)
	var alpn []string
	for _, a := range alpns {
		if s, ok := a.(string); ok {
			alpn = append(alpn, s)
		}
	}
	if len(alpn) > 0 {
		params["alpn"] = strings.Join(alpn, ",")
	}
	if sniValue, ok := searchKey(tlsSetting, "serverName"); ok {
		params["sni"], _ = sniValue.(string)
	}

	tlsSettings, _ := searchKey(tlsSetting, "settings")
	if tlsSetting != nil {
		if fpValue, ok := searchKey(tlsSettings, "fingerprint"); ok {
			params["fp"], _ = fpValue.(string)
		}
		// ECH parity with the browser generator, which emits `ech` from
		// tls.settings.echConfigList; the subscription generators dropped
		// it, so ECH inbounds handed subscribers a link that could not
		// use ECH at all.
		if echValue, ok := searchKey(tlsSettings, "echConfigList"); ok {
			if ech, ok := echValue.(string); ok && ech != "" {
				params["ech"] = ech
			}
		}
	}
	applySelfSignedTLSParams(stream, params)
}

// applySelfSignedTLSParams marks a link as skip-verification when the
// inbound's TLS certificate is the panel-generated self-signed one
// (see streamkeys.go for the verdict). A self-signed cert can never
// verify in a stock client, so a link that does not say so dies in
// the handshake with an x509 error and nothing actionable — the
// failure that took out every TLS entry of the 2026-11-29 test set
// whose cert was panel-generated. The verdict is read off the
// certificate itself: an inbound with a genuine cert gets no flag,
// and neither does one whose cert cannot be determined. When the
// link carries no SNI yet, the cert's own name is filled in — the
// only name the handshake can be checked against.
func applySelfSignedTLSParams(stream map[string]any, params map[string]string) {
	selfSigned, name := streamSelfSigned(stream)
	if !selfSigned {
		return
	}
	params["allowInsecure"] = "1"
	if params["sni"] == "" && name != "" {
		params["sni"] = name
	}
}

func applyVmessTLSParams(stream map[string]any, obj map[string]any) {
	tlsSetting, _ := stream["tlsSettings"].(map[string]any)
	alpns, _ := tlsSetting["alpn"].([]any)
	if len(alpns) > 0 {
		var alpn []string
		for _, a := range alpns {
			if aStr, ok := a.(string); ok {
				alpn = append(alpn, aStr)
			}
		}
		obj["alpn"] = strings.Join(alpn, ",")
	}
	if sniValue, ok := searchKey(tlsSetting, "serverName"); ok {
		obj["sni"], _ = sniValue.(string)
	}

	tlsSettings, _ := searchKey(tlsSetting, "settings")
	if tlsSetting != nil {
		if fpValue, ok := searchKey(tlsSettings, "fingerprint"); ok {
			obj["fp"], _ = fpValue.(string)
		}
		if echValue, ok := searchKey(tlsSettings, "echConfigList"); ok {
			if ech, ok := echValue.(string); ok && ech != "" {
				obj["ech"] = ech
			}
		}
	}
}

func applyShareRealityParams(stream map[string]any, params map[string]string) {
	params["security"] = "reality"
	realitySetting, _ := stream["realitySettings"].(map[string]any)
	realitySettings, _ := searchKey(realitySetting, "settings")
	if realitySetting != nil {
		if sniValue, ok := searchKey(realitySetting, "serverNames"); ok {
			sNames, _ := sniValue.([]any)
			if len(sNames) > 0 {
				params["sni"], _ = sNames[random.Num(len(sNames))].(string)
			}
		}
		// The public key is resolved (and, when storage never wrote
		// it, derived from the private key) by realityPublicKey: a
		// REALITY link without pbk is a link no client can build a
		// config from at all, which is exactly what inbounds created
		// without a settings.publicKey used to hand out.
		if pbk := realityPublicKey(realitySetting); pbk != "" {
			params["pbk"] = pbk
		}
		if sidValue, ok := searchKey(realitySetting, "shortIds"); ok {
			shortIds, _ := sidValue.([]any)
			if len(shortIds) > 0 {
				params["sid"], _ = shortIds[random.Num(len(shortIds))].(string)
			}
		}
		params["fp"] = realityFingerprint(realitySetting)
		if pqvValue, ok := searchKey(realitySettings, "mldsa65Verify"); ok {
			if pqv, ok := pqvValue.(string); ok && len(pqv) > 0 {
				params["pqv"] = pqv
			}
		}
		params["spx"] = "/" + random.Seq(15)
	}
}

func buildVmessLink(obj map[string]any) string {
	jsonStr, _ := json.MarshalIndent(obj, "", "  ")
	return "vmess://" + base64.StdEncoding.EncodeToString(jsonStr)
}

func cloneVmessShareObj(baseObj map[string]any, newSecurity string) map[string]any {
	newObj := map[string]any{}
	for key, value := range baseObj {
		if !(newSecurity == "none" && (key == "alpn" || key == "sni" || key == "fp")) {
			newObj[key] = value
		}
	}
	return newObj
}

func (s *SubService) buildVmessExternalProxyLinks(externalProxies []any, baseObj map[string]any, inbound *model.Inbound, email string) string {
	var links strings.Builder
	for index, externalProxy := range externalProxies {
		ep, _ := externalProxy.(map[string]any)
		newSecurity, _ := ep["forceTls"].(string)
		newObj := cloneVmessShareObj(baseObj, newSecurity)
		newObj["ps"] = s.genRemark(inbound, email, epRemark(ep))
		dest, _ := ep["dest"].(string)
		portF, _ := ep["port"].(float64)
		newObj["add"] = dest
		newObj["port"] = int(portF)

		if newSecurity != "same" {
			newObj["tls"] = newSecurity
		}
		if index > 0 {
			links.WriteString("\n")
		}
		links.WriteString(buildVmessLink(newObj))
	}
	return links.String()
}

func buildLinkWithParams(link string, params map[string]string, fragment string) string {
	parsedURL, err := url.Parse(link)
	if err != nil || parsedURL == nil {
		return link
	}
	q := parsedURL.Query()
	for k, v := range params {
		q.Add(k, v)
	}
	parsedURL.RawQuery = q.Encode()
	parsedURL.Fragment = fragment
	return parsedURL.String()
}

func buildLinkWithParamsAndSecurity(link string, params map[string]string, fragment, security string, omitTLSFields bool) string {
	parsedURL, err := url.Parse(link)
	if err != nil || parsedURL == nil {
		return link
	}
	q := parsedURL.Query()
	for k, v := range params {
		if k == "security" {
			v = security
		}
		if omitTLSFields && (k == "alpn" || k == "sni" || k == "fp") {
			continue
		}
		q.Add(k, v)
	}
	parsedURL.RawQuery = q.Encode()
	parsedURL.Fragment = fragment
	return parsedURL.String()
}

func (s *SubService) buildExternalProxyURLLinks(
	externalProxies []any,
	params map[string]string,
	baseSecurity string,
	makeLink func(dest string, port int) string,
	makeRemark func(ep map[string]any) string,
) string {
	links := make([]string, 0, len(externalProxies))
	for _, externalProxy := range externalProxies {
		ep, _ := externalProxy.(map[string]any)
		newSecurity, _ := ep["forceTls"].(string)
		dest, _ := ep["dest"].(string)
		portF, okPort := ep["port"].(float64)
		if dest == "" || !okPort {
			continue
		}
		port := int(portF)

		securityToApply := baseSecurity
		if newSecurity != "same" {
			securityToApply = newSecurity
		}

		links = append(
			links,
			buildLinkWithParamsAndSecurity(
				makeLink(dest, port),
				params,
				makeRemark(ep),
				securityToApply,
				newSecurity == "none",
			),
		)
	}
	return strings.Join(links, "\n")
}

func cloneStringMap(source map[string]string) map[string]string {
	cloned := make(map[string]string, len(source))
	maps.Copy(cloned, source)
	return cloned
}

// genRemark composes the node name a client displays: the inbound remark, the
// email and a per-protocol extra, in the operator's configured order, plus the
// remaining traffic and days when Show Info is on.
//
// Any of the three parts can be empty and the order is configurable (the panel lets
// the inbound remark be dropped entirely), so the name is NOT guaranteed to
// distinguish two memberships of one account on its own. That is why every exit
// runs through subScope.uniqueName rather than the composition trying to be unique
// by construction.
func (s *SubService) genRemark(inbound *model.Inbound, email string, extra string) string {
	// An empty remarkModel (setting never written) panicked on [0].
	remarkModel := s.remarkModel
	if remarkModel == "" {
		remarkModel = " ieo"
	}
	separationChar := string(remarkModel[0])
	orderChars := remarkModel[1:]
	orders := map[byte]string{
		'i': "",
		'e': "",
		'o': "",
	}
	if len(email) > 0 {
		orders['e'] = email
	}
	if len(inbound.Remark) > 0 {
		orders['i'] = inbound.Remark
	}
	if len(extra) > 0 {
		orders['o'] = extra
	}

	var remark []string
	for i := 0; i < len(orderChars); i++ {
		char := orderChars[i]
		order, exists := orders[char]
		if exists && order != "" {
			remark = append(remark, order)
		}
	}

	if s.showInfo {
		// The account's own figures when it has an account, this inbound's preloaded
		// row otherwise. Reading the preload alone is what left an account served on
		// three inbounds showing its remaining traffic and days on ONE node and
		// nothing on the other two, since its single client_traffics row can only
		// name one of them.
		stats, _, statsExist := s.resolveTraffic(inbound, email)

		// Get remained days
		if statsExist {
			if !stats.Enable {
				return s.scope.uniqueName(fmt.Sprintf("⛔️N/A%s%s", separationChar, strings.Join(remark, separationChar)), inbound, separationChar)
			}
			if vol := stats.Total - (stats.Up + stats.Down); vol > 0 {
				remark = append(remark, fmt.Sprintf("%s%s", common.FormatTraffic(vol), "📊"))
			}
			now := time.Now().Unix()
			switch exp := stats.ExpiryTime / 1000; {
			case exp > 0:
				remainingSeconds := exp - now
				days := remainingSeconds / 86400
				hours := (remainingSeconds % 86400) / 3600
				minutes := (remainingSeconds % 3600) / 60
				if days > 0 {
					if hours > 0 {
						remark = append(remark, fmt.Sprintf("%dD,%dH⏳", days, hours))
					} else {
						remark = append(remark, fmt.Sprintf("%dD⏳", days))
					}
				} else if hours > 0 {
					remark = append(remark, fmt.Sprintf("%dH⏳", hours))
				} else {
					remark = append(remark, fmt.Sprintf("%dM⏳", minutes))
				}
			case exp < 0:
				days := exp / -86400
				hours := (exp % -86400) / 3600
				minutes := (exp % -3600) / 60
				if days > 0 {
					if hours > 0 {
						remark = append(remark, fmt.Sprintf("%dD,%dH⏳", days, hours))
					} else {
						remark = append(remark, fmt.Sprintf("%dD⏳", days))
					}
				} else if hours > 0 {
					remark = append(remark, fmt.Sprintf("%dH⏳", hours))
				} else {
					remark = append(remark, fmt.Sprintf("%dM⏳", minutes))
				}
			}
		}
	}
	// Every exit goes through the namer: a node name that collides with one already
	// handed out in this response would REPLACE it in the client. See uniqueName.
	return s.scope.uniqueName(strings.Join(remark, separationChar), inbound, separationChar)
}

func searchKey(data any, key string) (any, bool) {
	switch val := data.(type) {
	case map[string]any:
		for k, v := range val {
			if k == key {
				return v, true
			}
			if result, ok := searchKey(v, key); ok {
				return result, true
			}
		}
	case []any:
		for _, v := range val {
			if result, ok := searchKey(v, key); ok {
				return result, true
			}
		}
	}
	return nil, false
}

// xhttpModeledKeys are the xhttpSettings keys the panel form models
// structurally. Anything else in the blob (a hand edit, xray's own nested
// `extra` object, a key from a newer core) is passed through to the client
// verbatim. Mirrors xHTTPStreamSettings.STRUCTURED_KEYS in
// web/assets/js/model/inbound.js.
var xhttpModeledKeys = map[string]struct{}{
	"path": {}, "host": {}, "headers": {}, "scMaxBufferedPosts": {},
	"scMaxEachPostBytes": {}, "scStreamUpServerSecs": {}, "noSSEHeader": {},
	"xPaddingBytes": {}, "mode": {}, "xPaddingObfsMode": {}, "xPaddingKey": {},
	"xPaddingHeader": {}, "xPaddingPlacement": {}, "xPaddingMethod": {},
	"uplinkHTTPMethod": {}, "sessionPlacement": {}, "sessionKey": {},
	"seqPlacement": {}, "seqKey": {}, "uplinkDataPlacement": {},
	"uplinkDataKey": {}, "uplinkChunkSize": {}, "noGRPCHeader": {},
	"scMinPostsIntervalMs": {}, "serverMaxHeaderBytes": {}, "xmux": {},
	"downloadSettings": {},
}

// xhttpShareDefaults is the value the xhttp form starts each field on. A share
// link only carries a field once the admin has actually moved it off this
// default: a stock xhttp inbound has to keep producing a short link (QR codes
// stop being scannable fast) and links handed out before this existed must not
// change.
//
// Numbers are float64 because these come out of encoding/json, so a value that
// is a string in the stored blob never compares equal to a numeric default and
// is (correctly) shared. Mirrors XHTTP_SHARE_DEFAULTS in inbound.js.
//
// SCALARS ONLY. The values here are compared against whatever the stored blob
// holds, and comparing two `any` values that both carry the same uncomparable
// dynamic type (a map, a slice) panics at runtime, which would take the whole
// subscription endpoint down. xmux and downloadSettings are objects and are
// therefore handled explicitly in collectXhttpShareFields, not from this table.
var xhttpShareDefaults = map[string]any{
	"scMaxBufferedPosts":   float64(30),
	"scMaxEachPostBytes":   "1000000",
	"scStreamUpServerSecs": "20-80",
	"uplinkChunkSize":      float64(0),
	"scMinPostsIntervalMs": "30",
	"serverMaxHeaderBytes": float64(0),
}

// xhttpShareFields are the plain scalar xhttp settings copied through as-is
// once they differ from xhttpShareDefaults (no default means "skip when
// empty"). The xPadding* / headers / noSSEHeader / noGRPCHeader fields need
// shaping and xmux / downloadSettings are objects, so collectXhttpShareFields
// handles all of those explicitly instead.
var xhttpShareFields = []string{
	"scMaxBufferedPosts", "scMaxEachPostBytes", "scStreamUpServerSecs",
	"uplinkHTTPMethod", "sessionPlacement", "sessionKey", "seqPlacement",
	"seqKey", "uplinkDataPlacement", "uplinkDataKey", "uplinkChunkSize",
	"scMinPostsIntervalMs", "serverMaxHeaderBytes",
}

// xhttpXmuxDefaults are xray's own xmux defaults, which are also what both
// panel forms start on. Mirrors XHTTP_XMUX_DEFAULTS in
// web/assets/js/model/inbound.js; the numbers are float64 for the same reason
// as in xhttpShareDefaults (they arrive through encoding/json).
var xhttpXmuxDefaults = map[string]any{
	"maxConcurrency":   "16-32",
	"maxConnections":   float64(0),
	"cMaxReuseTimes":   float64(0),
	"hMaxRequestTimes": "600-900",
	"hMaxReusableSecs": "1800-3000",
	"hKeepAlivePeriod": float64(0),
}

// normalizeXhttpXmux fills in every xmux key the stored blob left out, so the
// client is handed the same six values the panel form shows.
//
// A key that is PRESENT but empty is kept as-is rather than pushed back to the
// default. The core reads an empty Int32Range as 0 (ParseRangeString treats ""
// as zero, it does not reject it), and 0 is the only way to say "this strategy
// is off": clearing maxConcurrency is exactly how an admin switches to the
// maxConnections strategy, and the two settings are mutually exclusive. Unknown
// sub-keys (a newer core's cMaxLifetimeMs, a hand edit) ride along untouched.
//
// Mirrors xHTTPStreamSettings.normalizeXmux in web/assets/js/model/inbound.js.
func normalizeXhttpXmux(raw any) map[string]any {
	out := make(map[string]any, len(xhttpXmuxDefaults))
	for key, value := range xhttpXmuxDefaults {
		out[key] = value
	}
	src, ok := raw.(map[string]any)
	if !ok {
		return out
	}
	for key, value := range src {
		if value == nil {
			continue
		}
		out[key] = value
	}
	return out
}

// normalizeXhttpDownloadSettings reduces downloadSettings to "a non-empty JSON
// object, or nothing". A null, a scalar, an array or an empty object all mean
// not set, and the key then has to be omitted entirely rather than shared
// empty: xray builds a whole StreamConfig out of whatever is there, and an
// empty one is not the same thing as none. Mirrors
// xHTTPStreamSettings.normalizeDownloadSettings in inbound.js.
func normalizeXhttpDownloadSettings(raw any) map[string]any {
	obj, ok := raw.(map[string]any)
	if !ok || len(obj) == 0 {
		return nil
	}
	return obj
}

// collectXhttpShareFields gathers every xhttp setting a client has to match
// the server on, minus path / host / mode which the link already carries as
// its own top-level params.
//
// An xhttp client that guesses any of these wrong does not degrade, it fails.
// Before this existed only path / host / mode plus the xPadding* subset were
// propagated, so a server configured with a custom session/seq/uplink
// placement, an uplink HTTP method or extra headers silently diverged from the
// client: the client kept xray's defaults, hit the server and was rejected
// (the padding case logs "invalid padding" on the inbound; the client-visible
// symptom was "xhttp doesn't connect").
//
// Mirrored on the JS side by Inbound.collectXhttpShareFields in
// web/assets/js/model/inbound.js. The two generators have to agree key for
// key, because the panel's copy-link button and the subscription URL must not
// hand out two different configs for one inbound.
func collectXhttpShareFields(xhttp map[string]any) map[string]any {
	out := map[string]any{}
	if xhttp == nil {
		return out
	}

	// Unmodeled keys ride through verbatim.
	for key, value := range xhttp {
		if _, modeled := xhttpModeledKeys[key]; modeled {
			continue
		}
		out[key] = value
	}

	// xPaddingBytes is emitted even when it still holds the panel default,
	// which is what this generator has always done. Clients already in the
	// field read it, so narrowing it now would break working links.
	if xpb, ok := xhttp["xPaddingBytes"].(string); ok && len(xpb) > 0 {
		out["xPaddingBytes"] = xpb
	}
	if obfs, ok := xhttp["xPaddingObfsMode"].(bool); ok && obfs {
		out["xPaddingObfsMode"] = true
		// The obfs-mode-only fields: only populate the ones the admin
		// actually set, so xray-core falls back to its own defaults for
		// the rest instead of seeing spurious empty strings.
		for _, field := range []string{"xPaddingKey", "xPaddingHeader", "xPaddingPlacement", "xPaddingMethod"} {
			if v, ok := xhttp[field].(string); ok && len(v) > 0 {
				out[field] = v
			}
		}
	}

	if headers := normalizeXhttpHeaders(xhttp["headers"]); len(headers) > 0 {
		out["headers"] = headers
	}
	if noSSE, ok := xhttp["noSSEHeader"].(bool); ok && noSSE {
		out["noSSEHeader"] = true
	}
	if noGRPC, ok := xhttp["noGRPCHeader"].(bool); ok && noGRPC {
		out["noGRPCHeader"] = true
	}

	for _, field := range xhttpShareFields {
		value, present := xhttp[field]
		if !present || value == nil {
			continue
		}
		if s, isStr := value.(string); isStr && s == "" {
			continue
		}
		// reflect.DeepEqual and not ==: comparing two `any` values panics at
		// runtime when both hold the same uncomparable dynamic type, and the
		// values on the left come straight out of a stored blob that anyone
		// with panel access can hand-edit into a map or a slice. A panic here
		// takes the subscription endpoint down for every client, not just the
		// one inbound, so the comparison has to be one that cannot panic.
		if def, hasDefault := xhttpShareDefaults[field]; hasDefault && reflect.DeepEqual(value, def) {
			continue
		}
		out[field] = value
	}

	// xmux and downloadSettings are objects, so they stay out of the scalar
	// loop above and out of xhttpShareDefaults entirely (see the note there).
	//
	// xmux goes on the wire only once the admin has moved a knob off the stock
	// set, and then it goes whole: a partial xmux would leave the client
	// filling the gaps from its own defaults, which is the exact kind of silent
	// server/client divergence this function exists to prevent.
	if xmux := normalizeXhttpXmux(xhttp["xmux"]); !reflect.DeepEqual(xmux, xhttpXmuxDefaults) {
		out["xmux"] = xmux
	}

	// downloadSettings has no default at all, so it rides verbatim whenever it
	// is set. Except in stream-one mode, where the core rejects it outright
	// (transport_internet.go: `Can not use "downloadSettings" in "stream-one"
	// mode.`) and rejects the entire config with it. The panel will not save
	// that combination, but a blob hand-edited outside the panel can still hold
	// it, and a link no client can build is worse than a link that quietly
	// drops one key.
	if download := normalizeXhttpDownloadSettings(xhttp["downloadSettings"]); download != nil {
		if mode, _ := xhttp["mode"].(string); mode != "stream-one" {
			out["downloadSettings"] = download
		}
	}

	return out
}

// normalizeXhttpHeaders flattens a stored headers map to the name -> single
// string shape xray expects on the client side. The panel always writes that
// shape, but an imported or hand-edited inbound can carry the multi-value
// name -> [v1, v2] form; the panel form collapses that to the last value when
// it loads (XrayCommonClass.toV2Headers), so do the same here rather than let
// the two generators disagree. Entries with an empty name or value are
// dropped, again matching toV2Headers.
func normalizeXhttpHeaders(raw any) map[string]any {
	headers, ok := raw.(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]any, len(headers))
	for name, value := range headers {
		if name == "" {
			continue
		}
		switch v := value.(type) {
		case string:
			if v != "" {
				out[name] = v
			}
		case []any:
			if len(v) == 0 {
				continue
			}
			if last, isStr := v[len(v)-1].(string); isStr && last != "" {
				out[name] = last
			}
		}
	}
	return out
}

// applyXhttpShareParams writes the xhttp settings into the URL query params of
// a vless:// / trojan:// / ss:// link. Two encodings are used so every popular
// client can read at least one:
//
//   - x_padding_bytes=<range>  flat param, understood by sing-box and its
//     derivatives (Podkop, OpenWRT sing-box, Karing, NekoBox) which never
//     look inside `extra`.
//   - extra=<url-encoded-json> the whole xhttp object, which is how xray-core
//     clients (v2rayNG, Happ, Furious, Exclave) pick it up.
func applyXhttpShareParams(xhttp map[string]any, params map[string]string) {
	if xhttp == nil {
		return
	}

	if xpb, ok := xhttp["xPaddingBytes"].(string); ok && len(xpb) > 0 {
		params["x_padding_bytes"] = xpb
	}

	extra := collectXhttpShareFields(xhttp)
	if len(extra) > 0 {
		if b, err := marshalShareJSON(extra); err == nil {
			params["extra"] = string(b)
		}
	}
}

// marshalShareJSON writes JSON the way JavaScript's JSON.stringify does.
// encoding/json escapes the three HTML-significant characters (less-than,
// greater-than, ampersand) into their \u form by default, which would make
// this blob differ byte for byte from the one the panel's copy-link button
// builds for the very same inbound. One header value carrying an ampersand
// is enough to trigger it.
func marshalShareJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

var kcpMaskToHeaderType = map[string]string{
	"header-dns":       "dns",
	"header-dtls":      "dtls",
	"header-srtp":      "srtp",
	"header-utp":       "utp",
	"header-wechat":    "wechat-video",
	"header-wireguard": "wireguard",
}

var validFinalMaskUDPTypes = map[string]struct{}{
	"salamander":       {},
	"mkcp-aes128gcm":   {},
	"header-dns":       {},
	"header-dtls":      {},
	"header-srtp":      {},
	"header-utp":       {},
	"header-wechat":    {},
	"header-wireguard": {},
	"mkcp-original":    {},
	"xdns":             {},
	"xicmp":            {},
	"noise":            {},
	"header-custom":    {},
}

var validFinalMaskTCPTypes = map[string]struct{}{
	"header-custom": {},
	"fragment":      {},
	"sudoku":        {},
}

// applyKcpShareParams reconstructs legacy KCP share-link fields from either
// the historical kcpSettings.header/seed shape or the current finalmask model.
// This keeps subscription output compatible while avoiding panics when older
// keys are absent from modern inbounds.
func applyKcpShareParams(stream map[string]any, params map[string]string) {
	extractKcpShareFields(stream).applyToParams(params)
}

func applyKcpShareObj(stream map[string]any, obj map[string]any) {
	extractKcpShareFields(stream).applyToObj(obj)
}

type kcpShareFields struct {
	headerType string
	seed       string
	mtu        int
	tti        int
}

func (f kcpShareFields) applyToParams(params map[string]string) {
	if f.headerType != "" && f.headerType != "none" {
		params["headerType"] = f.headerType
	}
	setStringParam(params, "seed", f.seed)
	setIntParam(params, "mtu", f.mtu)
	setIntParam(params, "tti", f.tti)
}

func (f kcpShareFields) applyToObj(obj map[string]any) {
	if f.headerType != "" && f.headerType != "none" {
		obj["type"] = f.headerType
	}
	setStringField(obj, "path", f.seed)
	setIntField(obj, "mtu", f.mtu)
	setIntField(obj, "tti", f.tti)
}

func extractKcpShareFields(stream map[string]any) kcpShareFields {
	fields := kcpShareFields{headerType: "none"}

	if kcp, ok := stream["kcpSettings"].(map[string]any); ok {
		if header, ok := kcp["header"].(map[string]any); ok {
			if value, ok := header["type"].(string); ok && value != "" {
				fields.headerType = value
			}
		}
		if value, ok := kcp["seed"].(string); ok && value != "" {
			fields.seed = value
		}
		if value, ok := readPositiveInt(kcp["mtu"]); ok {
			fields.mtu = value
		}
		if value, ok := readPositiveInt(kcp["tti"]); ok {
			fields.tti = value
		}
	}

	for _, rawMask := range normalizedFinalMaskUDPMasks(stream["finalmask"]) {
		mask, _ := rawMask.(map[string]any)
		if mask == nil {
			continue
		}
		maskType, _ := mask["type"].(string)
		if mapped, ok := kcpMaskToHeaderType[maskType]; ok {
			fields.headerType = mapped
			continue
		}

		switch maskType {
		case "mkcp-original":
			fields.seed = ""
		case "mkcp-aes128gcm":
			fields.seed = ""
			settings, _ := mask["settings"].(map[string]any)
			if value, ok := settings["password"].(string); ok && value != "" {
				fields.seed = value
			}
		}
	}

	return fields
}

func readPositiveInt(value any) (int, bool) {
	switch number := value.(type) {
	case int:
		return number, number > 0
	case int32:
		return int(number), number > 0
	case int64:
		return int(number), number > 0
	case float32:
		parsed := int(number)
		return parsed, parsed > 0
	case float64:
		parsed := int(number)
		return parsed, parsed > 0
	default:
		return 0, false
	}
}

func setStringParam(params map[string]string, key, value string) {
	if value == "" {
		delete(params, key)
		return
	}
	params[key] = value
}

func setIntParam(params map[string]string, key string, value int) {
	if value <= 0 {
		delete(params, key)
		return
	}
	params[key] = fmt.Sprintf("%d", value)
}

func setStringField(obj map[string]any, key, value string) {
	if value == "" {
		delete(obj, key)
		return
	}
	obj[key] = value
}

func setIntField(obj map[string]any, key string, value int) {
	if value <= 0 {
		delete(obj, key)
		return
	}
	obj[key] = value
}

// applyFinalMaskParams exports the finalmask payload as the compact
// `fm=<json>` share-link field used by v2rayN-compatible clients.
func applyFinalMaskParams(finalmask map[string]any, params map[string]string) {
	if fm, ok := marshalFinalMask(finalmask); ok {
		params["fm"] = fm
	}
}

func applyFinalMaskObj(finalmask map[string]any, obj map[string]any) {
	if fm, ok := marshalFinalMask(finalmask); ok {
		obj["fm"] = fm
	}
}

func marshalFinalMask(finalmask map[string]any) (string, bool) {
	normalized := normalizeFinalMask(finalmask)
	if !hasFinalMaskContent(normalized) {
		return "", false
	}
	b, err := json.Marshal(normalized)
	if err != nil || len(b) == 0 || string(b) == "null" {
		return "", false
	}
	return string(b), true
}

func normalizeFinalMask(finalmask map[string]any) map[string]any {
	tcpMasks := normalizedFinalMaskTCPMasks(finalmask)
	udpMasks := normalizedFinalMaskUDPMasks(finalmask)
	quicParams, hasQuicParams := finalmask["quicParams"].(map[string]any)

	if len(tcpMasks) == 0 && len(udpMasks) == 0 && !hasQuicParams {
		return nil
	}

	result := map[string]any{}
	if len(tcpMasks) > 0 {
		result["tcp"] = tcpMasks
	}
	if len(udpMasks) > 0 {
		result["udp"] = udpMasks
	}
	if hasQuicParams && len(quicParams) > 0 {
		result["quicParams"] = quicParams
	}
	return result
}

func normalizedFinalMaskTCPMasks(value any) []any {
	finalmask, _ := value.(map[string]any)
	if finalmask == nil {
		return nil
	}
	rawMasks, _ := finalmask["tcp"].([]any)
	if len(rawMasks) == 0 {
		return nil
	}

	normalized := make([]any, 0, len(rawMasks))
	for _, rawMask := range rawMasks {
		mask, _ := rawMask.(map[string]any)
		if mask == nil {
			continue
		}
		maskType, _ := mask["type"].(string)
		if _, ok := validFinalMaskTCPTypes[maskType]; !ok || maskType == "" {
			continue
		}

		normalizedMask := map[string]any{"type": maskType}
		if settings, ok := mask["settings"].(map[string]any); ok && len(settings) > 0 {
			normalizedMask["settings"] = settings
		}
		normalized = append(normalized, normalizedMask)
	}

	if len(normalized) == 0 {
		return nil
	}
	return normalized
}

func normalizedFinalMaskUDPMasks(value any) []any {
	finalmask, _ := value.(map[string]any)
	if finalmask == nil {
		return nil
	}
	rawMasks, _ := finalmask["udp"].([]any)
	if len(rawMasks) == 0 {
		return nil
	}

	normalized := make([]any, 0, len(rawMasks))
	for _, rawMask := range rawMasks {
		mask, _ := rawMask.(map[string]any)
		if mask == nil {
			continue
		}
		maskType, _ := mask["type"].(string)
		if _, ok := validFinalMaskUDPTypes[maskType]; !ok || maskType == "" {
			continue
		}

		normalizedMask := map[string]any{"type": maskType}
		if settings, ok := mask["settings"].(map[string]any); ok && len(settings) > 0 {
			normalizedMask["settings"] = settings
		}
		normalized = append(normalized, normalizedMask)
	}

	if len(normalized) == 0 {
		return nil
	}
	return normalized
}

func hasFinalMaskContent(value any) bool {
	switch v := value.(type) {
	case nil:
		return false
	case string:
		return len(v) > 0
	case map[string]any:
		for _, item := range v {
			if hasFinalMaskContent(item) {
				return true
			}
		}
		return false
	case []any:
		return slices.ContainsFunc(v, hasFinalMaskContent)
	default:
		return true
	}
}

func searchHost(headers any) string {
	data, _ := headers.(map[string]any)
	for k, v := range data {
		if strings.EqualFold(k, "host") {
			// Both branches asserted string unconditionally (the second
			// via a catch-all `case any`), so a non-string Host header
			// value in a hand-edited stream blob panicked link generation.
			if hosts, ok := v.([]any); ok {
				if len(hosts) > 0 {
					host, _ := hosts[0].(string)
					return host
				}
				return ""
			}
			host, _ := v.(string)
			return host
		}
	}

	return ""
}

// PageData is a view model for subpage.html
// PageData contains data for rendering the subscription information page.
type PageData struct {
	Host         string
	BasePath     string
	SId          string
	Download     string
	Upload       string
	Total        string
	Used         string
	Remained     string
	Expire       int64
	LastOnline   int64
	Datepicker   string
	DownloadByte int64
	UploadByte   int64
	TotalByte    int64
	SubUrl       string
	SubJsonUrl   string
	SubClashUrl  string
	Result       []string
	Configs      []SubConfigLink
	// SubTitle / SupportUrl are the owning reseller's page branding, resolved
	// by the controller (subId → client → owner → profile) and set after
	// BuildPageData, like Configs. Empty means the global defaults apply.
	SubTitle   string
	SupportUrl string
}

// ClientEmailBySubId resolves the account email behind a subscription id, or
// "" when the subId matches no client. It walks the same inbounds GetSubs
// renders from, so the branding lookup can never disagree with the page
// about whose subscription this is.
func (s *SubService) ClientEmailBySubId(subId string) string {
	inbounds, err := s.getInboundsBySubId(subId)
	if err != nil {
		return ""
	}
	for _, inbound := range inbounds {
		clients, err := s.inboundService.GetClients(inbound)
		if err != nil {
			continue
		}
		for _, client := range clients {
			if client.SubID == subId {
				return client.Email
			}
		}
	}
	return ""
}

// ClientEnabledBySubId reports whether the account behind a subscription id
// is enabled on any inbound serving it, walking the same inbounds
// ClientEmailBySubId resolves from. The aggregated traffic cannot answer
// this: the quota fold (subAccount.go) deliberately carries only usage
// figures, never the enable flag, so its Enable field is always false.
func (s *SubService) ClientEnabledBySubId(subId string) bool {
	inbounds, err := s.getInboundsBySubId(subId)
	if err != nil {
		return false
	}
	for _, inbound := range inbounds {
		clients, err := s.inboundService.GetClients(inbound)
		if err != nil {
			continue
		}
		for _, client := range clients {
			if client.SubID == subId && client.Enable {
				return true
			}
		}
	}
	return false
}

// IsClientOnline reports whether the account with this email currently has a
// live connection, per the inbound service's online-clients tracking (the
// same source the panel's own client lists use). It backs the isOnline value
// exposed to custom subscription page templates and the ?format=info view.
func (s *SubService) IsClientOnline(email string) bool {
	if email == "" {
		return false
	}
	return slices.Contains(s.inboundService.GetOnlineClients(), email)
}

// ResolveRequest extracts scheme and host info from request/headers consistently.
// ResolveRequest extracts scheme, host, and header information from an HTTP request.
func (s *SubService) ResolveRequest(c *gin.Context) (scheme string, host string, hostWithPort string, hostHeader string) {
	// scheme
	scheme = "http"
	if c.Request.TLS != nil || strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}

	// base host (no port)
	if h, err := getHostFromXFH(c.GetHeader("X-Forwarded-Host")); err == nil && h != "" {
		host = h
	}
	if host == "" {
		var err error
		host, _, err = net.SplitHostPort(c.Request.Host)
		if err != nil {
			host = c.Request.Host
		}
	}
	if host == "" {
		host = c.GetHeader("X-Real-IP")
	}

	// host:port for URLs
	hostWithPort = c.GetHeader("X-Forwarded-Host")
	if hostWithPort == "" {
		hostWithPort = c.Request.Host
	}
	if hostWithPort == "" {
		hostWithPort = host
	}

	// header display host
	hostHeader = c.GetHeader("X-Forwarded-Host")
	if hostHeader == "" {
		hostHeader = c.Request.Host
	}
	if hostHeader == "" {
		hostHeader = host
	}
	return
}

// BuildURLs constructs absolute subscription and JSON subscription URLs for a given subscription ID.
// It prioritizes configured URIs, then individual settings, and finally falls back to request-derived components.
func (s *SubService) BuildURLs(scheme, hostWithPort, subPath, subJsonPath, subClashPath, subId string) (subURL, subJsonURL, subClashURL string) {
	if subId == "" {
		return "", "", ""
	}

	configuredSubURI, _ := s.settingService.GetSubURI()
	configuredSubJsonURI, _ := s.settingService.GetSubJsonURI()
	configuredSubClashURI, _ := s.settingService.GetSubClashURI()

	var baseScheme, baseHostWithPort string
	if configuredSubURI == "" || configuredSubJsonURI == "" || configuredSubClashURI == "" {
		baseScheme, baseHostWithPort = s.getBaseSchemeAndHost(scheme, hostWithPort)
	}

	subURL = s.buildSingleURL(configuredSubURI, baseScheme, baseHostWithPort, subPath, subId)
	subJsonURL = s.buildSingleURL(configuredSubJsonURI, baseScheme, baseHostWithPort, subJsonPath, subId)
	subClashURL = s.buildSingleURL(configuredSubClashURI, baseScheme, baseHostWithPort, subClashPath, subId)

	return subURL, subJsonURL, subClashURL
}

// getBaseSchemeAndHost determines the base scheme and host from settings or falls back to request values
func (s *SubService) getBaseSchemeAndHost(requestScheme, requestHostWithPort string) (string, string) {
	subDomain, err := s.settingService.GetSubDomain()
	if err != nil || subDomain == "" {
		return requestScheme, requestHostWithPort
	}

	// Get port and TLS settings
	subPort, _ := s.settingService.GetSubPort()
	subKeyFile, _ := s.settingService.GetSubKeyFile()
	subCertFile, _ := s.settingService.GetSubCertFile()

	// Determine scheme from TLS configuration
	scheme := "http"
	if subKeyFile != "" && subCertFile != "" {
		scheme = "https"
	}

	// Build host:port, always include port for clarity
	hostWithPort := fmt.Sprintf("%s:%d", subDomain, subPort)

	return scheme, hostWithPort
}

// buildSingleURL constructs a single URL using configured URI or base components
func (s *SubService) buildSingleURL(configuredURI, baseScheme, baseHostWithPort, basePath, subId string) string {
	if configuredURI != "" {
		return s.joinPathWithID(configuredURI, subId)
	}

	baseURL := fmt.Sprintf("%s://%s", baseScheme, baseHostWithPort)
	return s.joinPathWithID(baseURL+basePath, subId)
}

// joinPathWithID safely joins a base path with a subscription ID
func (s *SubService) joinPathWithID(basePath, subId string) string {
	if strings.HasSuffix(basePath, "/") {
		return basePath + subId
	}
	return basePath + "/" + subId
}

// BuildPageData parses header and prepares the template view model.
// BuildPageData constructs page data for rendering the subscription information page.
func (s *SubService) BuildPageData(subId string, hostHeader string, traffic xray.ClientTraffic, lastOnline int64, subs []string, subURL, subJsonURL, subClashURL string, basePath string) PageData {
	download := common.FormatTraffic(traffic.Down)
	upload := common.FormatTraffic(traffic.Up)
	total := "∞"
	used := common.FormatTraffic(traffic.Up + traffic.Down)
	remained := ""
	if traffic.Total > 0 {
		total = common.FormatTraffic(traffic.Total)
		left := max(traffic.Total-(traffic.Up+traffic.Down), 0)
		remained = common.FormatTraffic(left)
	}

	return PageData{
		Host:         hostHeader,
		BasePath:     basePath,
		SId:          subId,
		Download:     download,
		Upload:       upload,
		Total:        total,
		Used:         used,
		Remained:     remained,
		Expire:       traffic.ExpiryTime / 1000,
		LastOnline:   lastOnline,
		Datepicker:   s.resolveDatepicker(),
		DownloadByte: traffic.Down,
		UploadByte:   traffic.Up,
		TotalByte:    traffic.Total,
		SubUrl:       subURL,
		SubJsonUrl:   subJsonURL,
		SubClashUrl:  subClashURL,
		Result:       subs,
	}
}

func getHostFromXFH(s string) (string, error) {
	if strings.Contains(s, ":") {
		realHost, _, err := net.SplitHostPort(s)
		if err != nil {
			return "", err
		}
		return realHost, nil
	}
	return s, nil
}
