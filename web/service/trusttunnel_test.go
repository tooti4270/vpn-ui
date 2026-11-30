package service

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// TrustTunnel fixtures (phase 2.11): one trusttunnel inbound with an
// enabled client, a manually disabled one, a panel-depleted one and a
// passwordless one — the mieru fixture shape.
func trusttunnelInbound(hostname string) *model.Inbound {
	return &model.Inbound{
		Id: 22, Port: 12015, Protocol: model.TrustTunnel, Enable: true, Tag: "inbound-12015",
		Settings: `{"hostname":"` + hostname + `","clients":[
			{"email":"alice@example.com","password":"alice-pass","enable":true},
			{"email":"bob@example.com","password":"bob-pass","enable":false},
			{"email":"carol@example.com","password":"carol-pass","enable":true},
			{"email":"dave@example.com","password":"","enable":true}]}`,
	}
}

func trusttunnelClients(t *testing.T, ib *model.Inbound) []model.Client {
	t.Helper()
	clients, err := (&InboundService{}).GetClients(ib)
	if err != nil {
		t.Fatal(err)
	}
	return clients
}

func TestTrustTunnelRenderShape(t *testing.T) {
	ib := trusttunnelInbound("tt.example.com")
	files, names, err := RenderTrustTunnelConfigs(ib, trusttunnelClients(t, ib), map[string]bool{"carol@example.com": false})
	if err != nil {
		t.Fatal(err)
	}
	// Only alice survives: bob is disabled, carol is panel-depleted,
	// dave has no password.
	if len(names) != 1 || names[0] != "alice@example.com" {
		t.Fatalf("served users = %v, want [alice@example.com]", names)
	}
	vpn := string(files["vpn.toml"])
	// The [listen_protocols] section with all three subsections is
	// mandatory in v1.3.1 — without it the endpoint panics per request
	// (its metrics server rides the HTTP/1 codec that unwraps it).
	for _, want := range []string{
		`listen_address = "0.0.0.0:12015"`,
		"[listen_protocols.http1]", "[listen_protocols.http2]", "[listen_protocols.quic]",
		"[metrics]", "per_client_metrics = true",
		`address = "127.0.0.1:31022"`,
		"allow_private_network_connections = false",
	} {
		if !strings.Contains(vpn, want) {
			t.Errorf("vpn.toml missing %q:\n%s", want, vpn)
		}
	}
	hosts := string(files["hosts.toml"])
	if !strings.Contains(hosts, `hostname = "tt.example.com"`) ||
		!strings.Contains(hosts, "cert.pem") || !strings.Contains(hosts, "key.pem") {
		t.Errorf("hosts.toml wrong:\n%s", hosts)
	}
	cred := string(files["credentials.toml"])
	if !strings.Contains(cred, `username = "alice@example.com"`) ||
		!strings.Contains(cred, `password = "alice-pass"`) {
		t.Errorf("credentials.toml wrong:\n%s", cred)
	}
	for _, gone := range []string{"bob@example.com", "carol@example.com", "dave@example.com"} {
		if strings.Contains(cred, gone) {
			t.Errorf("credentials.toml serves filtered client %s", gone)
		}
	}
	if err := checkTrustTunnelConfigs(files); err != nil {
		t.Errorf("rendered config fails its own pre-flight: %v", err)
	}
}

func TestTrustTunnelRenderNoUsers(t *testing.T) {
	ib := trusttunnelInbound("tt.example.com")
	files, names, err := RenderTrustTunnelConfigs(ib, nil, nil)
	if err != nil || files != nil || names != nil {
		t.Errorf("empty render = (%v, %v, %v), want all empty", files, names, err)
	}
}

func TestTrustTunnelHostnameFallback(t *testing.T) {
	ib := trusttunnelInbound("")
	if got := trustTunnelHostname(ib); got != "localhost" {
		t.Errorf("empty hostname + wildcard listen = %q, want localhost", got)
	}
	ib.Listen = "vpn.example.com"
	if got := trustTunnelHostname(ib); got != "vpn.example.com" {
		t.Errorf("empty hostname + named listen = %q, want the listen address", got)
	}
	ib2 := trusttunnelInbound("tt.example.com")
	ib2.Listen = "vpn.example.com"
	if got := trustTunnelHostname(ib2); got != "tt.example.com" {
		t.Errorf("settings hostname = %q, want it to win over listen", got)
	}
	// An IP literal can never be a TLS SNI (rustls discards it and the
	// endpoint then drops every connection), so it resolves to
	// localhost no matter which field it came from.
	ib3 := trusttunnelInbound("203.0.113.7")
	if got := trustTunnelHostname(ib3); got != "localhost" {
		t.Errorf("IP settings hostname = %q, want localhost", got)
	}
	ib4 := trusttunnelInbound("")
	ib4.Listen = "203.0.113.7"
	if got := trustTunnelHostname(ib4); got != "localhost" {
		t.Errorf("IP listen address = %q, want localhost", got)
	}
	ib5 := trusttunnelInbound("2001:db8::1")
	if got := trustTunnelHostname(ib5); got != "localhost" {
		t.Errorf("IPv6 settings hostname = %q, want localhost", got)
	}
}

func TestTrustTunnelCertLifecycle(t *testing.T) {
	dir := t.TempDir()
	cert1, key1, err := loadOrCreateTrustTunnelCert(dir, "tt.example.com")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(cert1)
	if block == nil {
		t.Fatal("generated cert is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.DNSNames) == 0 || cert.DNSNames[0] != "tt.example.com" {
		t.Errorf("cert DNSNames = %v, want tt.example.com first", cert.DNSNames)
	}
	// Reuse: same hostname returns the persisted pair byte-for-byte.
	cert2, key2, err := loadOrCreateTrustTunnelCert(dir, "tt.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if string(cert1) != string(cert2) || string(key1) != string(key2) {
		t.Error("same hostname did not reuse the persisted cert")
	}
	// Hostname change regenerates.
	cert3, _, err := loadOrCreateTrustTunnelCert(dir, "other.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if string(cert3) == string(cert1) {
		t.Error("hostname change did not regenerate the cert")
	}
	block3, _ := pem.Decode(cert3)
	cert3x, err := x509.ParseCertificate(block3.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, n := range cert3x.DNSNames {
		if n == "other.example.com" {
			found = true
		}
	}
	if !found {
		t.Errorf("regenerated cert DNSNames = %v, want other.example.com among them", cert3x.DNSNames)
	}
}

func TestTrustTunnelValidationRejectsNodeTarget(t *testing.T) {
	newInboundDB(t)
	oldNode := seedAuxNode(t, "tt-old", "1.1.0", "trusttunnel")
	capableNode := seedAuxNode(t, "tt-ok", "1.2.0", "trusttunnel")
	ib := trusttunnelInbound("tt.example.com")
	if err := validateSidecarInbound(ib, []int{0}); err != nil {
		t.Errorf("local target rejected: %v", err)
	}
	// Since fix section 3 trusttunnel travels: an incapable node is
	// refused by the capability gate, a capable one passes.
	err := validateSidecarInbound(ib, []int{oldNode.Id})
	if err == nil || !strings.Contains(err.Error(), "update the node agent") {
		t.Errorf("old-agent node target error = %v, want the capability refusal", err)
	}
	if err := validateSidecarInbound(ib, []int{capableNode.Id}); err != nil {
		t.Errorf("capable node target rejected: %v", err)
	}
	for _, bad := range []string{
		`{"hostname":"https://vpn.example.com"}`,
		`{"hostname":"vpn.example.com:443"}`,
		`{"hostname":"vpn example.com"}`,
	} {
		if err := ValidateProtocolSettings(model.TrustTunnel, bad); err == nil {
			t.Errorf("bad hostname accepted: %s", bad)
		}
	}
	for _, good := range []string{`{"hostname":"vpn.example.com"}`, `{"hostname":""}`, `{}`} {
		if err := ValidateProtocolSettings(model.TrustTunnel, good); err != nil {
			t.Errorf("good settings rejected: %s: %v", good, err)
		}
	}
}

// The recorded /clients shape from the pinned v1.3.1 endpoint, with the
// direction mapping proven empirically in the phase-2.11 battery: a
// download-only transfer moved "inbound", an upload-only one moved
// "outbound" — so inbound folds to Down and outbound to Up.
func TestTrustTunnelMetricsParser(t *testing.T) {
	out := []byte(`[{"username":"alice@example.com","ip":"127.0.0.1","sessions":1,"inbound":306622,"outbound":745},{"username":"","ip":"127.0.0.1","sessions":1,"inbound":0,"outbound":0},{"username":"bob@example.com","ip":null,"sessions":0,"inbound":7,"outbound":3}]`)
	got, err := parseTrustTunnelClients(out)
	if err != nil {
		t.Fatal(err)
	}
	if got["alice@example.com"] != (trusttunnelUserCounters{Up: 745, Down: 306622}) {
		t.Errorf("alice = %v, want up=outbound 745 down=inbound 306622 (v1.3.1 labels are swapped)", got["alice@example.com"])
	}
	if got["bob@example.com"] != (trusttunnelUserCounters{Up: 3, Down: 7}) {
		t.Errorf("bob = %v", got["bob@example.com"])
	}
	if _, ok := got[""]; ok {
		t.Error("unauthenticated (empty-name) session was kept")
	}
	if _, err := parseTrustTunnelClients([]byte("not json")); err == nil {
		t.Error("garbage body parsed without error")
	}
}

func TestTrustTunnelDeltaFold(t *testing.T) {
	known := map[string]bool{"alice@example.com": true, "bob@example.com": true}
	prev := map[string]trusttunnelUserCounters{"alice@example.com": {Up: 100, Down: 1000}}
	current := map[string]trusttunnelUserCounters{
		"alice@example.com":    {Up: 150, Down: 1300},
		"bob@example.com":      {Up: 40, Down: 90},
		"stranger@example.com": {Up: 999, Down: 999},
	}
	records, state := foldTrustTunnelDeltas(22, current, prev, known)
	byEmail := map[string]*xray.ClientTraffic{}
	for _, r := range records {
		byEmail[r.Email] = r
		if r.InboundId != 22 {
			t.Errorf("record for %s stamped inbound %d, want 22", r.Email, r.InboundId)
		}
	}
	if a := byEmail["alice@example.com"]; a == nil || a.Up != 50 || a.Down != 300 {
		t.Errorf("alice delta = %v, want up 50 down 300", a)
	}
	if b := byEmail["bob@example.com"]; b == nil || b.Up != 40 || b.Down != 90 {
		t.Errorf("bob first-sight delta = %v, want up 40 down 90", b)
	}
	if _, billed := byEmail["stranger@example.com"]; billed {
		t.Error("unknown user billed")
	}
	if _, baselined := state["stranger@example.com"]; baselined {
		t.Error("unknown user baselined")
	}
	// Restart persistence: re-folding the same counters against the
	// persisted state bills nothing.
	records2, _ := foldTrustTunnelDeltas(22, current, state, known)
	if len(records2) != 0 {
		t.Errorf("re-fold after restart billed %v, want nothing", records2)
	}
	// A counter that went backwards (endpoint restarted, counters
	// reset) folds as the new value.
	back := map[string]trusttunnelUserCounters{"alice@example.com": {Up: 10, Down: 20}}
	records3, _ := foldTrustTunnelDeltas(22, back, state, known)
	if len(records3) != 1 || records3[0].Up != 10 || records3[0].Down != 20 {
		t.Errorf("backwards fold = %v, want up 10 down 20", records3)
	}
}

func TestTrustTunnelExcludedFromXrayAndSingboxRenders(t *testing.T) {
	ib := trusttunnelInbound("tt.example.com")
	cfg := &xray.Config{}
	xs := &XrayService{}
	if err := xs.appendNativeInboundConfigs(cfg, []*model.Inbound{ib}, map[string]bool{}); err != nil {
		t.Fatal(err)
	}
	blob, _ := json.Marshal(cfg)
	if strings.Contains(string(blob), "trusttunnel") || strings.Contains(string(blob), "12015") {
		t.Errorf("trusttunnel inbound leaked into the Xray render: %s", blob)
	}
	clients := map[int][]model.Client{ib.Id: trusttunnelClients(t, ib)}
	r, err := RenderSingboxConfig([]*model.Inbound{ib}, clients, map[string]bool{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.InboundTags) != 0 || strings.Contains(string(r.Config), "trusttunnel") {
		t.Errorf("trusttunnel inbound leaked into the sing-box render: %s", r.Config)
	}
}
