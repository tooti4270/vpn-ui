package sub

import (
	"encoding/json"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Subscription-generator fixes (2026-11-29): the four defects Ali's own
// phone test caught in the DELIVERED subscription — REALITY links with
// no pbk, no insecure flag for the panel's self-signed cert, raw Hy2
// links pointing at the panel instead of the node, and no WireGuard
// entries at all. Each test pins the delivered artifact's shape, not
// the build data behind it.

// A fresh REALITY keypair, generated for these tests only.
const fixRealityPriv = "Y6X4mCJwcPGKHErD4MvHa8tmG2c2YDHL3-4Ph_7JjmQ"
const fixRealityPub = "eho8yrmH1axPNyQ2Stjv21gjkP2z4E7lWpYUrAXTbCU"

// Panel-style self-signed certificate (CN=localhost, issued by itself),
// stored the way the panel stores it: the PEM as an array of lines.
const fixSelfSignedCertLines = `["-----BEGIN CERTIFICATE-----","MIIC5jCCAc6gAwIBAgIBATANBgkqhkiG9w0BAQsFADAUMRIwEAYDVQQDEwlsb2Nh","bGhvc3QwHhcNMjYxMTI5MDczOTQ0WhcNMjYxMTMwMDgzOTQ0WjAUMRIwEAYDVQQD","Ewlsb2NhbGhvc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDmfu7N","QmU5XBIgbofZ31KyLXj/Y9hjE1jz8jIMzhV9hnxc7ZOOTb/PKa154VC1O3N9oCEI","F86QtZU0RohQ92iILzFEDzOQ8/FUEc0vzCLN2g5CCZWELCn4vvuPGUfikg7H5vk8","AqyZeUyZHlYIlZ2Nr3/0LcYqaHm+NrbqR2iDNPsn5r6B1LlEVVmwU+B0kenb/B59","vQxz6CtsvExa+cVzAzBm2898ycYU6Yi17f1LGuop3A/mqCSyS4qxYbxOyua2CIID","XJcFC2aSJQshpP/Qt0RsFL+8iq1guHCmZPnzZ+QhMRQ0hWeQT3gEDYq9a+QLLH3O","9ALKbo5F6OhZCkTvAgMBAAGjQzBBMA4GA1UdDwEB/wQEAwIFoDATBgNVHSUEDDAK","BggrBgEFBQcDATAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8AAAEwDQYJKoZIhvcN","AQELBQADggEBAIiQIubbV6Bg2+cNtdpkuhnKca4UAhB4XHfPhnF4dWHvbsWE2o7h","FX+47cO+0yAbEoWdHZQJYXG7pbIiVNGFadURidRXXOUZvMeBAyJF2w4p/GwID4YD","vocRWMgvOPlQbyMN23XGatDtHDbUONedhgNrYcOxeryXVb3wfjfcle+ynStr5ONL","vEBuvnbb+2RYpaXVWUArltnVibnsvmi1Yb11lfprjMjB29RrFdyWvVG+R3dDdc1N","q+z73A3HgAhQ+Dz75PsEnEs8DXzOsB2YjSHLUn8OvIZCDNeq/L+ckfzSsu1GZriu","jmBKrDP41LGGS2TJzGKVXwfzJFwUlmj0q0A=","-----END CERTIFICATE-----"]`

// A CA-issued leaf (CN=real.example.com) under a separate CA: the
// "genuine cert" control case — it must NOT attract insecure flags.
const fixCASignedCertLines = `["-----BEGIN CERTIFICATE-----","MIIDDTCCAfWgAwIBAgIBAzANBgkqhkiG9w0BAQsFADASMRAwDgYDVQQDEwdUZXN0","IENBMB4XDTI2MTEyOTA3Mzk0NVoXDTI2MTEzMDA4Mzk0NVowGzEZMBcGA1UEAxMQ","cmVhbC5leGFtcGxlLmNvbTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB","AMZomWIsz7pGe9EoUq8ESjV8AYZtmbrr/bJaN5N93sAEC8u/CvbjDdNALqY3XvPH","F2aIW9SwLh2ZVdKL/lyUPAWjgDi+8j+A3eX1CSETQQyde/Z1bTk/A/YgLSsWzbMC","89rHWgCGBs5k7HMMXyKlsZ5XC9LJKq/ZUE54r0MeZdJ1gQeNMqYZHZVqtUmN45LN","uBVpJ2LkdeULeJ6Sz5/NCS3fVxjPM5MZ7vzsy1Ue4vQ+tF8ZsPO87znJwc3g+Ck+","Dz3rlie0OidzEvt/Tp+jgEsfC9I61LZpC1J85egqsZKzORPjitaSo/OAHJ5ZZIaC","bJSFmcqnIoIpQfZQVcWbe08CAwEAAaNlMGMwDgYDVR0PAQH/BAQDAgWgMBMGA1Ud","JQQMMAoGCCsGAQUFBwMBMB8GA1UdIwQYMBaAFM1PlcS+EUSlfZl91ToueaoALwOV","MBsGA1UdEQQUMBKCEHJlYWwuZXhhbXBsZS5jb20wDQYJKoZIhvcNAQELBQADggEB","AJooHi9WavACNugsR03jMZagnprAIv3FqAhRkL3SvkIqs+pWKKsxAueQh2/6fkyT","0Cjf0ql3Z6OGzmOeTwLT1pr9/toXaxHlnMLSp/VSTJF/kvgWkvgxt74qblUjNP/9","K1rTn+A/I7mJYrGwl+7tK7LItk3d2UMoziAvPksGoYH5B6L4GfIJ8NkAesC+e7bu","VJJ9NUWeH8tvilkB1ps6uNp7UT1j6E6uV1WSGj36989HT6CzGH/e8L4019wgCliU","pStYC4v4M+qG1mAhJvw2okXdFIo4q5ipBnJeen/WNyNW3jnn8mQYpmDtXxQxUY6q","aS53ivmTfFiXYOzRq6JqA68=","-----END CERTIFICATE-----"]`

func fixSeedInbound(t *testing.T, ib *model.Inbound) *model.Inbound {
	t.Helper()
	if err := database.InitDB(filepath.Join(t.TempDir(), "fix.db")); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	if err := database.GetDB().Create(ib).Error; err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	t.Cleanup(func() {
		database.GetDB().Where("inbound_id = ?", ib.Id).Delete(&model.InboundHost{})
		database.GetDB().Delete(&model.Inbound{}, ib.Id)
	})
	return ib
}

func fixTLSStream(certLines string) string {
	return `{"network":"tcp","security":"tls","tlsSettings":{"certificates":[{"certificate":` + certLines + `,"key":[]}]}}`
}

func TestDeriveRealityPublicKey(t *testing.T) {
	if got := deriveRealityPublicKey(fixRealityPriv); got != fixRealityPub {
		t.Errorf("derive(%q) = %q, want %q", fixRealityPriv, got, fixRealityPub)
	}
	// The padded spelling of the same key derives identically.
	if got := deriveRealityPublicKey(fixRealityPriv + "="); got != fixRealityPub {
		t.Errorf("derive(padded) = %q, want %q", got, fixRealityPub)
	}
	for _, bad := range []string{"", "not-a-key", "AAAA"} {
		if got := deriveRealityPublicKey(bad); got != "" {
			t.Errorf("derive(%q) = %q, want empty", bad, got)
		}
	}
}

func TestRealityPublicKeyShapes(t *testing.T) {
	// The live stored shape: privateKey only, no settings sub-object.
	if got := realityPublicKey(map[string]any{"privateKey": fixRealityPriv}); got != fixRealityPub {
		t.Errorf("privateKey-only shape = %q, want derived %q", got, fixRealityPub)
	}
	// A stored settings.publicKey still wins (older/browser-built inbounds).
	stored := map[string]any{
		"privateKey": fixRealityPriv,
		"settings":   map[string]any{"publicKey": "STOREDPUB", "fingerprint": "firefox"},
	}
	if got := realityPublicKey(stored); got != "STOREDPUB" {
		t.Errorf("settings shape = %q, want STOREDPUB", got)
	}
	if got := realityFingerprint(stored); got != "firefox" {
		t.Errorf("fingerprint = %q, want firefox", got)
	}
	if got := realityFingerprint(map[string]any{"privateKey": fixRealityPriv}); got != "chrome" {
		t.Errorf("default fingerprint = %q, want chrome", got)
	}
	if got := realityPublicKey(nil); got != "" {
		t.Errorf("nil map = %q, want empty", got)
	}
}

func TestTlsSelfSignedVerdicts(t *testing.T) {
	parse := func(certLines string) map[string]any {
		var ts map[string]any
		raw := `{"certificates":[{"certificate":` + certLines + `}]}`
		if err := json.Unmarshal([]byte(raw), &ts); err != nil {
			t.Fatalf("unmarshal tlsSettings: %v", err)
		}
		return ts
	}
	if self, name := tlsSelfSigned(parse(fixSelfSignedCertLines)); !self || name != "localhost" {
		t.Errorf("self-signed fixture = (%v, %q), want (true, localhost)", self, name)
	}
	if self, _ := tlsSelfSigned(parse(fixCASignedCertLines)); self {
		t.Error("CA-signed fixture must NOT report self-signed")
	}
	if self, _ := tlsSelfSigned(map[string]any{}); self {
		t.Error("cert-less tlsSettings must NOT report self-signed")
	}
	if self, _ := tlsSelfSigned(nil); self {
		t.Error("nil tlsSettings must NOT report self-signed")
	}
	if self, _ := tlsSelfSigned(parse(`"garbage"`)); self {
		t.Error("unparseable certificate must NOT report self-signed")
	}
}

const fixRealityStream = `{"network":"tcp","security":"reality","realitySettings":{"show":false,"dest":"www.google.com:443","xver":0,"serverNames":["www.google.com"],"privateKey":"Y6X4mCJwcPGKHErD4MvHa8tmG2c2YDHL3-4Ph_7JjmQ","shortIds":["abcd1234"]},"tcpSettings":{"acceptProxyProtocol":false,"header":{"type":"none"}}}`

func TestVlessRealityLinkDerivedPbk(t *testing.T) {
	ib := hostTestInbound(t, fixRealityStream)
	link := hostTestService().genVlessLink(ib, hostTestEmail)
	for _, want := range []string{"security=reality", "pbk=" + fixRealityPub, "fp=chrome", "sid=abcd1234", "sni=www.google.com"} {
		if !strings.Contains(link, want) {
			t.Errorf("reality link missing %q: %s", want, link)
		}
	}
}

func TestSingboxRealityDerivedPbk(t *testing.T) {
	hostTestInbound(t, fixRealityStream)
	svc := NewSubSingboxService(hostTestService())
	raw, _, err := svc.GetSingbox("sub1", "panel.example")
	if err != nil {
		t.Fatalf("GetSingbox: %v", err)
	}
	cfg := parseSingbox(t, raw)
	var vless map[string]any
	for _, ob := range singboxProxies(t, cfg) {
		if ob["type"] == "vless" {
			vless = ob
		}
	}
	if vless == nil {
		t.Fatalf("no vless outbound: %v", cfg["outbounds"])
	}
	tls, _ := vless["tls"].(map[string]any)
	reality, _ := tls["reality"].(map[string]any)
	if reality == nil || reality["public_key"] != fixRealityPub || reality["short_id"] != "abcd1234" {
		t.Fatalf("sing-box reality wrong: %v", reality)
	}
	utls, _ := tls["utls"].(map[string]any)
	if utls == nil || utls["enabled"] != true || utls["fingerprint"] != "chrome" {
		t.Fatalf("sing-box reality utls wrong: %v", tls["utls"])
	}
}

func TestClashRealityDerivedPbk(t *testing.T) {
	hostTestInbound(t, fixRealityStream)
	svc := NewSubClashService(hostTestService())
	raw, _, err := svc.GetClash("sub1", "panel.example")
	if err != nil {
		t.Fatalf("GetClash: %v", err)
	}
	if !strings.Contains(raw, "public-key: "+fixRealityPub) {
		t.Errorf("clash reality-opts missing derived public-key:\n%s", raw)
	}
	if !strings.Contains(raw, "client-fingerprint: chrome") {
		t.Errorf("clash reality proxy missing client-fingerprint:\n%s", raw)
	}
}

func fixTrojanInbound(t *testing.T, certLines string) *model.Inbound {
	return fixSeedInbound(t, &model.Inbound{
		Remark: "TJ", Enable: true, Port: 8444, Protocol: model.Trojan,
		Tag:            "inbound-8444",
		Settings:       `{"clients":[{"password":"pw123","email":"u@test","enable":true,"subId":"sub1"}],"fallbacks":[]}`,
		StreamSettings: fixTLSStream(certLines),
	})
}

func TestTrojanLinkSelfSignedInsecure(t *testing.T) {
	ib := fixTrojanInbound(t, fixSelfSignedCertLines)
	link := hostTestService().genTrojanLink(ib, "u@test")
	if !strings.Contains(link, "allowInsecure=1") {
		t.Errorf("self-signed trojan link must carry allowInsecure=1: %s", link)
	}
	if !strings.Contains(link, "sni=localhost") {
		t.Errorf("self-signed trojan link must carry sni=localhost (the cert's name): %s", link)
	}
}

func TestTrojanLinkGenuineCertNoInsecure(t *testing.T) {
	ib := fixTrojanInbound(t, fixCASignedCertLines)
	link := hostTestService().genTrojanLink(ib, "u@test")
	if strings.Contains(link, "allowInsecure") {
		t.Errorf("CA-signed trojan link must NOT carry allowInsecure: %s", link)
	}
	if strings.Contains(link, "sni=localhost") {
		t.Errorf("CA-signed trojan link must NOT be given the localhost sni: %s", link)
	}
}

func TestHysteriaLinkNodeHostAndInsecure(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "fix.db")); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	node := &model.Node{Name: "N", Host: "node.example", Enable: true}
	if err := database.GetDB().Create(node).Error; err != nil {
		t.Fatalf("create node: %v", err)
	}
	stream := `{"network":"hysteria","security":"tls","tlsSettings":{"alpn":["h3"],"certificates":[{"certificate":` + fixSelfSignedCertLines + `,"key":[]}]}}`
	ib := &model.Inbound{
		Remark: "HY", Enable: true, Port: 443, Protocol: model.Hysteria,
		Tag: "inbound-443", NodeId: node.Id,
		Settings:       `{"version":2,"clients":[{"auth":"authpw","email":"u@test","enable":true,"subId":"sub1"}]}`,
		StreamSettings: stream,
	}
	if err := database.GetDB().Create(ib).Error; err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	link := hostTestService().genHysteriaLink(ib, "u@test")
	if !strings.Contains(link, "@node.example:443") {
		t.Errorf("node hysteria link must dial the NODE host: %s", link)
	}
	if strings.Contains(link, "panel.example") {
		t.Errorf("node hysteria link must NOT carry the panel host: %s", link)
	}
	if !strings.Contains(link, "allowInsecure=1") {
		t.Errorf("self-signed hysteria link must carry allowInsecure=1: %s", link)
	}
}

const fixWGSettings = `{"mtu":1420,"secretKey":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","pubKey":"ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=","clientNetwork":"10.10.0.0/24","clients":[{"email":"u@test","enable":true,"subId":"sub1","devices":[{"privKey":"QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8=","pubKey":"YGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn8=","psk":"gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8="}],"addresses":["10.10.0.2/32"]}]}`

func fixWGInbound(t *testing.T) *model.Inbound {
	return fixSeedInbound(t, &model.Inbound{
		Remark: "WG", Enable: true, Port: 51820, Protocol: model.WireGuard,
		Tag: "inbound-51820", Settings: fixWGSettings,
	})
}

func TestWireguardRawLink(t *testing.T) {
	fixWGInbound(t)
	svc := hostTestService()
	links, _, _, err := svc.GetSubs("sub1", "panel.example")
	if err != nil {
		t.Fatalf("GetSubs: %v", err)
	}
	var wg string
	for _, l := range links {
		if strings.HasPrefix(l, "wireguard://") {
			wg = l
		}
	}
	if wg == "" {
		t.Fatalf("no wireguard:// entry in the raw subscription: %v", links)
	}
	if !strings.Contains(wg, "@panel.example:51820") {
		t.Errorf("wireguard link endpoint wrong: %s", wg)
	}
	if !strings.Contains(wg, "publickey="+url.QueryEscape("ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=")) {
		t.Errorf("wireguard link must carry the SERVER public key: %s", wg)
	}
	if !strings.Contains(wg, "presharedkey="+url.QueryEscape("gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8=")) {
		t.Errorf("wireguard link must carry the device psk: %s", wg)
	}
}

func TestWireguardClashProxy(t *testing.T) {
	fixWGInbound(t)
	svc := NewSubClashService(hostTestService())
	raw, _, err := svc.GetClash("sub1", "panel.example")
	if err != nil {
		t.Fatalf("GetClash: %v", err)
	}
	for _, want := range []string{"type: wireguard", "private-key: QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8=", "public-key: ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=", "server: panel.example", "port: 51820"} {
		if !strings.Contains(raw, want) {
			t.Errorf("clash wireguard proxy missing %q:\n%s", want, raw)
		}
	}
}

func TestWireguardSingboxEndpoint(t *testing.T) {
	fixWGInbound(t)
	svc := NewSubSingboxService(hostTestService())
	raw, _, err := svc.GetSingbox("sub1", "panel.example")
	if err != nil {
		t.Fatalf("GetSingbox: %v", err)
	}
	cfg := parseSingbox(t, raw)
	eps, _ := cfg["endpoints"].([]any)
	if len(eps) != 1 {
		t.Fatalf("want exactly one endpoint, got %v", cfg["endpoints"])
	}
	ep, _ := eps[0].(map[string]any)
	if ep["type"] != "wireguard" || ep["private_key"] != "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8=" {
		t.Fatalf("sing-box endpoint wrong: %v", ep)
	}
	peers, _ := ep["peers"].([]any)
	if len(peers) != 1 {
		t.Fatalf("endpoint peers wrong: %v", ep["peers"])
	}
	peer, _ := peers[0].(map[string]any)
	if peer["public_key"] != "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=" || peer["address"] != "panel.example" {
		t.Fatalf("endpoint peer wrong: %v", peer)
	}
	if peer["pre_shared_key"] != "gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8=" {
		t.Fatalf("endpoint peer psk wrong: %v", peer)
	}
}
