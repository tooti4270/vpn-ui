package service

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// Sidecar fixtures: a VLESS+QUIC inbound and a VMess+HTTP inbound, the
// two shapes the phase-2.5 gate proved against the self-built sing-box
// (loopback traffic + per-user StatsService counters).
func sidecarQuicInbound() *model.Inbound {
	return &model.Inbound{
		Id: 11, Port: 18443, Protocol: model.VLESS, Enable: true, Tag: "inbound-18443",
		Listen:   "127.0.0.1",
		Settings: `{"clients":[{"email":"alice@example.com","id":"11111111-1111-1111-1111-111111111111","enable":true}]}`,
		StreamSettings: `{"network":"quic","security":"tls","quicSettings":{"security":"none","key":"","header":{"type":"none"}},` +
			`"tlsSettings":{"serverName":"example.com","alpn":["h3"],"certificates":[{"certificateFile":"/tmp/cert.pem","keyFile":"/tmp/key.pem"}]}}`,
	}
}

func sidecarHTTPInbound() *model.Inbound {
	return &model.Inbound{
		Id: 12, Port: 18444, Protocol: model.VMESS, Enable: true, Tag: "inbound-18444",
		Listen:   "127.0.0.1",
		Settings: `{"clients":[{"email":"bob@example.com","id":"22222222-2222-2222-2222-222222222222","enable":true}]}`,
		StreamSettings: `{"network":"http","security":"tls","httpSettings":{"host":["example.com"],"path":"/h2path","method":"GET"},` +
			`"tlsSettings":{"serverName":"example.com","alpn":["h2"],"certificates":[{"certificateFile":"/tmp/cert.pem","keyFile":"/tmp/key.pem"}]}}`,
	}
}

func TestSidecarSelectionMatrix(t *testing.T) {
	cases := []struct {
		protocol model.Protocol
		network  string
		want     bool
	}{
		{model.VLESS, "quic", true},
		{model.VLESS, "http", true},
		{model.VMESS, "quic", true},
		{model.VMESS, "http", true},
		{model.Trojan, "quic", true},
		{model.Trojan, "http", true},
		{model.Shadowsocks, "quic", false},
		{model.VLESS, "tcp", false},
		{model.VLESS, "xhttp", false},
		{model.VMESS, "ws", false},
	}
	for _, c := range cases {
		ib := &model.Inbound{Protocol: c.protocol, Enable: true,
			StreamSettings: `{"network":"` + c.network + `","security":"tls"}`}
		if got := IsSidecarInbound(ib); got != c.want {
			t.Errorf("%s/%s: IsSidecarInbound=%v, want %v", c.protocol, c.network, got, c.want)
		}
	}
	// Disabled rows leave the set.
	ib := sidecarQuicInbound()
	ib.Enable = false
	if IsSidecarInbound(ib) {
		t.Error("disabled sidecar inbound still in the set")
	}
}

func TestSingboxRenderShape(t *testing.T) {
	quic, httpIb := sidecarQuicInbound(), sidecarHTTPInbound()
	clients := map[int][]model.Client{}
	for _, ib := range []*model.Inbound{quic, httpIb} {
		cs, err := (&InboundService{}).GetClients(ib)
		if err != nil {
			t.Fatal(err)
		}
		clients[ib.Id] = cs
	}
	r, err := RenderSingboxConfig([]*model.Inbound{quic, httpIb}, clients, map[string]bool{})
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(r.Config, &cfg); err != nil {
		t.Fatal(err)
	}
	// v2ray_api block: loopback listen + stats naming both inbounds/users.
	exp, _ := cfg["experimental"].(map[string]any)
	api, _ := exp["v2ray_api"].(map[string]any)
	if api["listen"] != "127.0.0.1:10085" {
		t.Errorf("v2ray_api listen = %v", api["listen"])
	}
	stats, _ := api["stats"].(map[string]any)
	if stats["enabled"] != true {
		t.Error("stats not enabled")
	}
	// Inbounds: quic vless with h3 TLS + quic transport; http vmess with
	// host/path/method.
	ibs, _ := cfg["inbounds"].([]any)
	if len(ibs) != 2 {
		t.Fatalf("rendered %d inbounds, want 2", len(ibs))
	}
	byTag := map[string]map[string]any{}
	for _, raw := range ibs {
		m, _ := raw.(map[string]any)
		byTag[m["tag"].(string)] = m
	}
	q := byTag["inbound-18443"]
	if q["type"] != "vless" {
		t.Errorf("quic inbound type = %v", q["type"])
	}
	if tr, _ := q["transport"].(map[string]any); tr["type"] != "quic" {
		t.Errorf("quic transport = %v", tr)
	}
	users, _ := q["users"].([]any)
	if len(users) != 1 || users[0].(map[string]any)["name"] != "alice@example.com" ||
		users[0].(map[string]any)["uuid"] != "11111111-1111-1111-1111-111111111111" {
		t.Errorf("quic users = %v", users)
	}
	if tls, _ := q["tls"].(map[string]any); tls["certificate_path"] != "/tmp/cert.pem" || tls["key_path"] != "/tmp/key.pem" {
		t.Errorf("quic tls = %v", tls)
	}
	h := byTag["inbound-18444"]
	tr, _ := h["transport"].(map[string]any)
	if tr["type"] != "http" || tr["path"] != "/h2path" || tr["method"] != "GET" {
		t.Errorf("http transport = %v", tr)
	}
	if hosts, _ := tr["host"].([]any); len(hosts) != 1 || hosts[0] != "example.com" {
		t.Errorf("http host = %v", tr["host"])
	}
	// Stamps: each email sits on exactly one sidecar inbound.
	if r.EmailInbound["alice@example.com"] != 11 || r.EmailInbound["bob@example.com"] != 12 {
		t.Errorf("EmailInbound = %v", r.EmailInbound)
	}
	if r.Tags["inbound-18443"] != 11 || r.Tags["inbound-18444"] != 12 {
		t.Errorf("Tags = %v", r.Tags)
	}
}

func TestValidateSidecarInboundRejects(t *testing.T) {
	newInboundDB(t)
	oldNode := seedAuxNode(t, "validator-old", "1.1.0", "singbox")
	capableNode := seedAuxNode(t, "validator-ok", "1.2.0", "singbox")
	// Node target on an agent too old for the engines (fix section 3
	// replaced the blanket local-only refusal with the capability
	// gate; the full gate matrix lives in node_engines_test.go).
	if err := validateSidecarInbound(sidecarQuicInbound(), []int{oldNode.Id}); err == nil ||
		!strings.Contains(err.Error(), "update the node agent") {
		t.Errorf("old-agent node target: err = %v", err)
	}
	// Node target on a capable agent passes.
	if err := validateSidecarInbound(sidecarQuicInbound(), []int{capableNode.Id}); err != nil {
		t.Errorf("capable node target: err = %v", err)
	}
	// Local target passes.
	if err := validateSidecarInbound(sidecarQuicInbound(), []int{0}); err != nil {
		t.Errorf("local target: err = %v", err)
	}
	// Wrong protocol for the transport.
	ss := &model.Inbound{Protocol: model.Shadowsocks,
		StreamSettings: `{"network":"quic","security":"tls"}`}
	if err := validateSidecarInbound(ss, []int{0}); err == nil ||
		!strings.Contains(err.Error(), "only supports vless, vmess and trojan") {
		t.Errorf("shadowsocks+quic: err = %v", err)
	}
	// QUIC without TLS/REALITY.
	noTLS := sidecarQuicInbound()
	noTLS.StreamSettings = `{"network":"quic","security":"none"}`
	if err := validateSidecarInbound(noTLS, []int{0}); err == nil ||
		!strings.Contains(err.Error(), "requires TLS or REALITY") {
		t.Errorf("quic without tls: err = %v", err)
	}
	// VMess + REALITY.
	vmReality := sidecarHTTPInbound()
	vmReality.StreamSettings = `{"network":"quic","security":"reality","realitySettings":{"privateKey":"x","target":"a.com:443","serverNames":["a.com"]}}`
	if err := validateSidecarInbound(vmReality, []int{0}); err == nil ||
		!strings.Contains(err.Error(), "REALITY is not supported for VMess") {
		t.Errorf("vmess+reality: err = %v", err)
	}
	// A plain Xray inbound is untouched by the validator.
	tcp := &model.Inbound{Protocol: model.VLESS, StreamSettings: `{"network":"tcp","security":"tls"}`}
	if err := validateSidecarInbound(tcp, []int{3}); err != nil {
		t.Errorf("tcp on node wrongly rejected: %v", err)
	}
}

// TestXrayRenderExcludesSidecar: the core config must contain the plain
// TCP sibling and NOT the sidecar inbounds (the core would refuse the
// whole config over quic/http).
func TestXrayRenderExcludesSidecar(t *testing.T) {
	tcp := &model.Inbound{
		Id: 13, Port: 18445, Protocol: model.VLESS, Enable: true, Tag: "inbound-18445",
		Settings:       `{"clients":[{"email":"carol@example.com","id":"33333333-3333-3333-3333-333333333333","enable":true}]}`,
		StreamSettings: `{"network":"tcp","security":"none"}`,
	}
	cfg := &xray.Config{}
	xs := &XrayService{}
	if err := xs.appendNativeInboundConfigs(cfg, []*model.Inbound{sidecarQuicInbound(), sidecarHTTPInbound(), tcp}, map[string]bool{}); err != nil {
		t.Fatal(err)
	}
	if len(cfg.InboundConfigs) != 1 || cfg.InboundConfigs[0].Tag != "inbound-18445" {
		t.Fatalf("core config inbounds = %+v, want only inbound-18445", cfg.InboundConfigs)
	}
}

// TestFoldSingboxStatsFixture folds a recorded-shape stats map (the gate's
// real QueryStats output for bob) through the fold and checks the records
// the traffic job hands to AddTraffic.
func TestFoldSingboxStatsFixture(t *testing.T) {
	r := &singboxRender{
		EmailInbound: map[string]int{"bob@example.com": 12},
		Tags:         map[string]int{"inbound-18444": 12},
	}
	stats := map[string]int64{
		"user>>>bob@example.com>>>traffic>>>uplink":     341,
		"user>>>bob@example.com>>>traffic>>>downlink":   73704891,
		"inbound>>>inbound-18444>>>traffic>>>uplink":    341,
		"inbound>>>inbound-18444>>>traffic>>>downlink":  73704891,
		"outbound>>>direct>>>traffic>>>downlink":        73704891, // ignored: not a sidecar inbound tag
		"user>>>mallory@example.com>>>traffic>>>uplink": 5,        // unknown user still folds, unstamped
	}
	inb, clients := FoldSingboxStats(stats, r)
	if len(inb) != 1 || inb[0].Tag != "inbound-18444" || inb[0].Up != 341 || inb[0].Down != 73704891 {
		t.Errorf("inbound fold = %+v", inb)
	}
	if len(clients) != 2 {
		t.Fatalf("client fold = %+v", clients)
	}
	byEmail := map[string]int64{}
	stamp := map[string]int{}
	for _, c := range clients {
		byEmail[c.Email] = c.Down
		stamp[c.Email] = c.InboundId
	}
	if byEmail["bob@example.com"] != 73704891 || stamp["bob@example.com"] != 12 {
		t.Errorf("bob fold = down %d stamp %d", byEmail["bob@example.com"], stamp["bob@example.com"])
	}
	if stamp["mallory@example.com"] != 0 {
		t.Errorf("unknown user stamped %d, want 0", stamp["mallory@example.com"])
	}
}

// TestSingboxStatsProtoRoundTrip: the hand-rolled QueryStatsResponse
// decoder reads exactly the bytes the sing-box service emits (Stat
// messages under field 1), including multi-byte varints.
func TestSingboxStatsProtoRoundTrip(t *testing.T) {
	mkStat := func(name string, value int64) []byte {
		var s []byte
		s = appendStringField(s, 1, name)
		s = appendVarintField(s, 2, uint64(value))
		return appendBytesField(nil, 1, s)
	}
	var resp []byte
	resp = append(resp, mkStat("user>>>alice@example.com>>>traffic>>>uplink", 123456)...)
	resp = append(resp, mkStat("user>>>alice@example.com>>>traffic>>>downlink", 789)...)
	got, err := parseSingboxStatsResponse(resp)
	if err != nil {
		t.Fatal(err)
	}
	if got["user>>>alice@example.com>>>traffic>>>uplink"] != 123456 ||
		got["user>>>alice@example.com>>>traffic>>>downlink"] != 789 {
		t.Errorf("decoded = %v", got)
	}
	// The request encoder must set reset(2) + patterns(3) + regexp(4).
	req := encodeQueryStatsRequest(true)
	if len(req) == 0 {
		t.Fatal("empty request encoding")
	}
}

// --- shadowtls / snell (phase 2.9) -------------------------------------------
//
// Fixtures for the two native sidecar protocols, in the shapes the
// v1.14.6 battery proved on the panel server: a shadowtls inbound with
// TWO users carrying DISTINCT shadowsocks and shadowtls passwords
// through a users[] detour, and a snell v5 inbound with a userkey user.

func shadowtlsInbound() *model.Inbound {
	return &model.Inbound{
		Id: 31, Port: 18445, Protocol: model.ShadowTLS, Enable: true, Tag: "inbound-18445",
		Listen: "127.0.0.1",
		Settings: `{"clients":[` +
			`{"email":"alice@example.com","password":"ss-alice-pw","shadowTlsPassword":"st-alice-pw","enable":true},` +
			`{"email":"bob@example.com","password":"ss-bob-pw","shadowTlsPassword":"st-bob-pw","enable":true}],` +
			`"handshakeServer":"example.com","handshakePort":443,"handshakePassword":"st-global-pw","method":"aes-128-gcm","detourPassword":""}`,
	}
}

func snellInbound() *model.Inbound {
	return &model.Inbound{
		Id: 32, Port: 18448, Protocol: model.Snell, Enable: true, Tag: "inbound-18448",
		Listen:   "127.0.0.1",
		Settings: `{"clients":[{"email":"snell@example.com","snellUserkey":"userkey-snell-1","enable":true}],"psk":"snell-shared-psk","obfsMode":"off"}`,
	}
}

func renderOne(t *testing.T, ib *model.Inbound) (*singboxRender, map[string]map[string]any) {
	t.Helper()
	clients, err := (&InboundService{}).GetClients(ib)
	if err != nil {
		t.Fatal(err)
	}
	r, err := RenderSingboxConfig([]*model.Inbound{ib}, map[int][]model.Client{ib.Id: clients}, map[string]bool{})
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(r.Config, &cfg); err != nil {
		t.Fatal(err)
	}
	byTag := map[string]map[string]any{}
	for _, raw := range cfg["inbounds"].([]any) {
		m, _ := raw.(map[string]any)
		byTag[m["tag"].(string)] = m
	}
	return r, byTag
}

func TestShadowTLSRenderTwoUsers(t *testing.T) {
	ib := shadowtlsInbound()
	r, byTag := renderOne(t, ib)
	if !IsSidecarInbound(ib) {
		t.Error("shadowtls inbound not in the sidecar set")
	}
	st, ok := byTag["inbound-18445"]
	if !ok {
		t.Fatalf("no shadowtls inbound rendered: %v", byTag)
	}
	if st["type"] != "shadowtls" || st["version"] != float64(3) || st["password"] != "st-global-pw" {
		t.Errorf("st inbound = %v", st)
	}
	if hs, _ := st["handshake"].(map[string]any); hs["server"] != "example.com" || hs["server_port"] != float64(443) {
		t.Errorf("handshake = %v", st["handshake"])
	}
	if st["detour"] != "inbound-18445-ss" {
		t.Errorf("detour = %v", st["detour"])
	}
	// ST users: distinct per-user ST passwords, keyed by email.
	stUsers, _ := st["users"].([]any)
	if len(stUsers) != 2 {
		t.Fatalf("st users = %v", st["users"])
	}
	stPw := map[string]string{}
	for _, u := range stUsers {
		m, _ := u.(map[string]any)
		stPw[m["name"].(string)] = m["password"].(string)
	}
	if stPw["alice@example.com"] != "st-alice-pw" || stPw["bob@example.com"] != "st-bob-pw" {
		t.Errorf("st user passwords = %v", stPw)
	}
	// Detour: loopback-only, ephemeral port, users[] with the DISTINCT
	// SS passwords (not the ST ones, not a shared one).
	ss, ok := byTag["inbound-18445-ss"]
	if !ok {
		t.Fatalf("no detour inbound rendered: %v", byTag)
	}
	if ss["listen"] != "127.0.0.1" || ss["listen_port"] != float64(0) {
		t.Errorf("detour must bind loopback ephemeral, got %v:%v", ss["listen"], ss["listen_port"])
	}
	if ss["method"] != "aes-128-gcm" {
		t.Errorf("detour method = %v", ss["method"])
	}
	ssUsers, _ := ss["users"].([]any)
	ssPw := map[string]string{}
	for _, u := range ssUsers {
		m, _ := u.(map[string]any)
		ssPw[m["name"].(string)] = m["password"].(string)
	}
	if ssPw["alice@example.com"] != "ss-alice-pw" || ssPw["bob@example.com"] != "ss-bob-pw" {
		t.Errorf("detour user passwords = %v", ssPw)
	}
	// Stats registration: the ST tag and both emails are registered;
	// the detour tag is NOT (its counters would double-count).
	if r.Tags["inbound-18445"] != 31 {
		t.Errorf("Tags = %v", r.Tags)
	}
	if _, dup := r.Tags["inbound-18445-ss"]; dup {
		t.Error("detour tag registered for stats — double counting")
	}
	if r.EmailInbound["alice@example.com"] != 31 || r.EmailInbound["bob@example.com"] != 31 {
		t.Errorf("EmailInbound = %v", r.EmailInbound)
	}
}

func TestSnellRender(t *testing.T) {
	ib := snellInbound()
	if !IsSidecarInbound(ib) {
		t.Error("snell inbound not in the sidecar set")
	}
	r, byTag := renderOne(t, ib)
	sn, ok := byTag["inbound-18448"]
	if !ok {
		t.Fatalf("no snell inbound rendered: %v", byTag)
	}
	if sn["type"] != "snell" || sn["version"] != float64(5) || sn["psk"] != "snell-shared-psk" {
		t.Errorf("snell inbound = %v", sn)
	}
	if _, has := sn["obfs_mode"]; has {
		t.Errorf("obfs off must omit obfs_mode, got %v", sn)
	}
	users, _ := sn["users"].([]any)
	if len(users) != 1 || users[0].(map[string]any)["name"] != "snell@example.com" ||
		users[0].(map[string]any)["userkey"] != "userkey-snell-1" {
		t.Errorf("snell users = %v", sn["users"])
	}
	if r.EmailInbound["snell@example.com"] != 32 {
		t.Errorf("EmailInbound = %v", r.EmailInbound)
	}
	// obfs tls renders through.
	ib2 := snellInbound()
	ib2.Settings = strings.Replace(ib2.Settings, `"obfsMode":"off"`, `"obfsMode":"tls"`, 1)
	_, byTag2 := renderOne(t, ib2)
	if byTag2["inbound-18448"]["obfs_mode"] != "tls" {
		t.Errorf("obfs tls render = %v", byTag2["inbound-18448"])
	}
}

func TestNativeSidecarValidationRejects(t *testing.T) {
	newInboundDB(t)
	oldNode := seedAuxNode(t, "native-old", "1.1.0", "singbox")
	capableNode := seedAuxNode(t, "native-ok", "1.2.0", "singbox")
	// Node target on an incapable agent rejected for both protocols;
	// on a capable agent (fix section 3) both pass.
	for _, ib := range []*model.Inbound{shadowtlsInbound(), snellInbound()} {
		if err := validateSidecarInbound(ib, []int{oldNode.Id}); err == nil ||
			!strings.Contains(err.Error(), "update the node agent") {
			t.Errorf("%s old-agent node target: err = %v", ib.Protocol, err)
		}
		if err := validateSidecarInbound(ib, []int{capableNode.Id}); err != nil {
			t.Errorf("%s capable node target: err = %v", ib.Protocol, err)
		}
		if err := validateSidecarInbound(ib, []int{0}); err != nil {
			t.Errorf("%s local target: err = %v", ib.Protocol, err)
		}
	}
	// Bad detour method rejected.
	bad := shadowtlsInbound()
	bad.Settings = strings.Replace(bad.Settings, `"aes-128-gcm"`, `"aes-999-gcm"`, 1)
	if err := validateSidecarInbound(bad, []int{0}); err == nil ||
		!strings.Contains(err.Error(), "not a shadowsocks method") {
		t.Errorf("bad method: err = %v", err)
	}
	// Missing camouflage destination rejected.
	bad2 := shadowtlsInbound()
	bad2.Settings = strings.Replace(bad2.Settings, `"handshakeServer":"example.com"`, `"handshakeServer":""`, 1)
	if err := validateSidecarInbound(bad2, []int{0}); err == nil ||
		!strings.Contains(err.Error(), "handshakeServer") {
		t.Errorf("missing handshake server: err = %v", err)
	}
	// Bad snell obfs rejected; empty PSK rejected.
	bad3 := snellInbound()
	bad3.Settings = strings.Replace(bad3.Settings, `"obfsMode":"off"`, `"obfsMode":"bogus"`, 1)
	if err := validateSidecarInbound(bad3, []int{0}); err == nil ||
		!strings.Contains(err.Error(), "obfsMode") {
		t.Errorf("bad obfs: err = %v", err)
	}
	bad4 := snellInbound()
	bad4.Settings = strings.Replace(bad4.Settings, `"psk":"snell-shared-psk"`, `"psk":""`, 1)
	if err := validateSidecarInbound(bad4, []int{0}); err == nil ||
		!strings.Contains(err.Error(), "psk") {
		t.Errorf("empty psk: err = %v", err)
	}
}

// TestXrayRenderExcludesNativeSidecar: shadowtls/snell rows must never
// reach the core (it would refuse the whole config over either name).
func TestXrayRenderExcludesNativeSidecar(t *testing.T) {
	tcp := &model.Inbound{
		Id: 33, Port: 18449, Protocol: model.VLESS, Enable: true, Tag: "inbound-18449",
		Settings:       `{"clients":[{"email":"carol@example.com","id":"33333333-3333-3333-3333-333333333333","enable":true}]}`,
		StreamSettings: `{"network":"tcp","security":"none"}`,
	}
	cfg := &xray.Config{}
	xs := &XrayService{}
	if err := xs.appendNativeInboundConfigs(cfg, []*model.Inbound{shadowtlsInbound(), snellInbound(), tcp}, map[string]bool{}); err != nil {
		t.Fatal(err)
	}
	if len(cfg.InboundConfigs) != 1 || cfg.InboundConfigs[0].Tag != "inbound-18449" {
		t.Fatalf("core config inbounds = %+v, want only inbound-18449", cfg.InboundConfigs)
	}
}

// TestFoldSingboxStatsShadowTLS folds the battery's real counter shape
// for a shadowtls user: the ST layer reports user>>>email counters, and
// the fold stamps them with the ST inbound (never the detour, which is
// not a registered tag).
func TestFoldSingboxStatsShadowTLS(t *testing.T) {
	r := &singboxRender{
		EmailInbound: map[string]int{"alice@example.com": 31},
		Tags:         map[string]int{"inbound-18445": 31},
	}
	stats := map[string]int64{
		"user>>>alice@example.com>>>traffic>>>uplink":   234,
		"user>>>alice@example.com>>>traffic>>>downlink": 405,
		"inbound>>>inbound-18445>>>traffic>>>uplink":    234,
		"inbound>>>inbound-18445-ss>>>traffic>>>uplink": 999, // detour tag: not registered, must be ignored
	}
	inb, clients := FoldSingboxStats(stats, r)
	if len(clients) != 1 || clients[0].Email != "alice@example.com" ||
		clients[0].Up != 234 || clients[0].Down != 405 || clients[0].InboundId != 31 {
		t.Errorf("client fold = %+v", clients)
	}
	if len(inb) != 1 || inb[0].Tag != "inbound-18445" || inb[0].Up != 234 {
		t.Errorf("inbound fold = %+v", inb)
	}
}

// --- gecko Hysteria2 (fix section 1) -----------------------------------------
//
// A Hy2 inbound whose finalmask carries a gecko UDP mask belongs to the
// sidecar (the core rejects the mask type); salamander and no-obfs Hy2
// stay on the core and must never enter the set.

func geckoHysteriaInbound() *model.Inbound {
	return &model.Inbound{
		Id: 41, Port: 18449, Protocol: model.Hysteria, Enable: true, Tag: "inbound-18449",
		Listen:   "127.0.0.1",
		Settings: `{"version":2,"clients":[{"email":"gecko@example.com","auth":"auth-gecko-1","enable":true},{"email":"off@example.com","auth":"auth-off","enable":false}]}`,
		StreamSettings: `{"network":"hysteria","security":"tls",` +
			`"tlsSettings":{"serverName":"example.com","certificates":[{"certificateFile":"/tmp/cert.pem","keyFile":"/tmp/key.pem"}]},` +
			`"finalmask":{"udp":[{"type":"gecko","settings":{"password":"gecko-obfs-pw","minPacketSize":512,"maxPacketSize":1200}}]}}`,
	}
}

func TestGeckoHysteriaSelection(t *testing.T) {
	ib := geckoHysteriaInbound()
	if !IsSidecarInbound(ib) || !IsSidecarShaped(ib) {
		t.Error("gecko hysteria inbound not in the sidecar set")
	}
	// Salamander stays on the core.
	sal := geckoHysteriaInbound()
	sal.StreamSettings = strings.Replace(sal.StreamSettings, `"type":"gecko"`, `"type":"salamander"`, 1)
	if IsSidecarInbound(sal) || IsSidecarShaped(sal) {
		t.Error("salamander hysteria inbound entered the sidecar set")
	}
	// No mask at all stays on the core.
	plain := geckoHysteriaInbound()
	plain.StreamSettings = `{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"example.com","certificates":[{"certificateFile":"/tmp/cert.pem","keyFile":"/tmp/key.pem"}]}}`
	if IsSidecarInbound(plain) || IsSidecarShaped(plain) {
		t.Error("maskless hysteria inbound entered the sidecar set")
	}
	// Disabled: out of the live set, still shaped for the validator.
	ib.Enable = false
	if IsSidecarInbound(ib) {
		t.Error("disabled gecko inbound still in the live sidecar set")
	}
	if !IsSidecarShaped(ib) {
		t.Error("disabled gecko inbound lost its sidecar shape")
	}
	// A gecko mask on a non-hysteria protocol is never a sidecar inbound
	// (it is a save-time error instead).
	vless := sidecarQuicInbound()
	vless.StreamSettings = strings.Replace(vless.StreamSettings, `"network":"quic"`,
		`"network":"tcp","finalmask":{"udp":[{"type":"gecko","settings":{"password":"x"}}]}`, 1)
	if IsSidecarShaped(vless) {
		t.Error("vless with a stray gecko mask entered the sidecar set")
	}
}

func TestGeckoHysteriaRender(t *testing.T) {
	ib := geckoHysteriaInbound()
	r, byTag := renderOne(t, ib)
	hy, ok := byTag["inbound-18449"]
	if !ok {
		t.Fatalf("no hysteria2 inbound rendered: %v", byTag)
	}
	if hy["type"] != "hysteria2" || hy["listen_port"] != float64(18449) {
		t.Errorf("hy2 inbound = %v", hy)
	}
	obfs, _ := hy["obfs"].(map[string]any)
	if obfs["type"] != "gecko" || obfs["password"] != "gecko-obfs-pw" ||
		obfs["min_packet_size"] != float64(512) || obfs["max_packet_size"] != float64(1200) {
		t.Errorf("obfs = %v", hy["obfs"])
	}
	// Users: only the enabled client, password = its panel Auth.
	users, _ := hy["users"].([]any)
	if len(users) != 1 || users[0].(map[string]any)["name"] != "gecko@example.com" ||
		users[0].(map[string]any)["password"] != "auth-gecko-1" {
		t.Errorf("hy2 users = %v", hy["users"])
	}
	// TLS: the inbound's own cert files, ALPN defaulting to h3.
	tls, _ := hy["tls"].(map[string]any)
	if tls["certificate_path"] != "/tmp/cert.pem" || tls["key_path"] != "/tmp/key.pem" {
		t.Errorf("hy2 tls = %v", tls)
	}
	if alpn, _ := tls["alpn"].([]any); len(alpn) != 1 || alpn[0] != "h3" {
		t.Errorf("hy2 alpn = %v, want [h3]", tls["alpn"])
	}
	// Stats registration: tag + email stamped to this inbound.
	if r.Tags["inbound-18449"] != 41 || r.EmailInbound["gecko@example.com"] != 41 {
		t.Errorf("stamps: Tags=%v EmailInbound=%v", r.Tags, r.EmailInbound)
	}
	foundUser := false
	for _, u := range r.Users {
		if u == "gecko@example.com" {
			foundUser = true
		}
		if u == "off@example.com" {
			t.Error("disabled client registered in stats users")
		}
	}
	if !foundUser {
		t.Errorf("stats users = %v", r.Users)
	}
	// Packet sizes at 0 stay out of the render (client defaults).
	ib2 := geckoHysteriaInbound()
	ib2.StreamSettings = strings.Replace(ib2.StreamSettings, `,"minPacketSize":512,"maxPacketSize":1200`, ``, 1)
	_, byTag2 := renderOne(t, ib2)
	obfs2, _ := byTag2["inbound-18449"]["obfs"].(map[string]any)
	if _, has := obfs2["min_packet_size"]; has {
		t.Errorf("unset packet sizes leaked into the render: %v", obfs2)
	}
}

func TestGeckoHysteriaFold(t *testing.T) {
	r, _ := renderOne(t, geckoHysteriaInbound())
	stats := map[string]int64{
		"user>>>gecko@example.com>>>traffic>>>uplink":   111,
		"user>>>gecko@example.com>>>traffic>>>downlink": 222222,
		"inbound>>>inbound-18449>>>traffic>>>uplink":    111,
		"inbound>>>inbound-18449>>>traffic>>>downlink":  222222,
	}
	inb, clients := FoldSingboxStats(stats, r)
	if len(inb) != 1 || inb[0].Tag != "inbound-18449" || inb[0].Up != 111 || inb[0].Down != 222222 {
		t.Errorf("inbound fold = %+v", inb)
	}
	if len(clients) != 1 || clients[0].Email != "gecko@example.com" ||
		clients[0].InboundId != 41 || clients[0].Up != 111 || clients[0].Down != 222222 {
		t.Errorf("client fold = %+v", clients)
	}
}

func TestGeckoValidation(t *testing.T) {
	newInboundDB(t)
	oldNode := seedAuxNode(t, "gecko-old", "1.1.0", "singbox")
	capableNode := seedAuxNode(t, "gecko-ok", "1.2.0", "singbox")
	ok := geckoHysteriaInbound()
	if err := validateSidecarInbound(ok, []int{0}); err != nil {
		t.Errorf("local gecko inbound rejected: %v", err)
	}
	if err := validateSidecarInbound(ok, []int{oldNode.Id}); err == nil ||
		!strings.Contains(err.Error(), "update the node agent") {
		t.Errorf("old-agent node target: err = %v", err)
	}
	if err := validateSidecarInbound(ok, []int{capableNode.Id}); err != nil {
		t.Errorf("capable node target: err = %v", err)
	}
	cases := []struct {
		name   string
		mutate func(*model.Inbound)
		want   string
	}{
		{"v1", func(ib *model.Inbound) {
			ib.Settings = strings.Replace(ib.Settings, `"version":2`, `"version":1`, 1)
		}, "Hysteria2 (version 2)"},
		{"no password", func(ib *model.Inbound) {
			ib.StreamSettings = strings.Replace(ib.StreamSettings, `"password":"gecko-obfs-pw"`, `"password":""`, 1)
		}, "requires a password"},
		{"salamander too", func(ib *model.Inbound) {
			ib.StreamSettings = strings.Replace(ib.StreamSettings, `{"type":"gecko"`,
				`{"type":"salamander","settings":{"password":"s"}},{"type":"gecko"`, 1)
		}, "ONE obfs"},
		{"no tls", func(ib *model.Inbound) {
			ib.StreamSettings = strings.Replace(ib.StreamSettings, `"security":"tls"`, `"security":"none"`, 1)
		}, "requires TLS"},
		{"bad sizes", func(ib *model.Inbound) {
			ib.StreamSettings = strings.Replace(ib.StreamSettings, `"minPacketSize":512`, `"minPacketSize":1300`, 1)
		}, "minPacketSize"},
	}
	for _, c := range cases {
		ib := geckoHysteriaInbound()
		c.mutate(ib)
		if err := validateSidecarInbound(ib, []int{0}); err == nil ||
			!strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want containing %q", c.name, err, c.want)
		}
	}
	// Gecko mask on a non-hysteria protocol.
	vless := sidecarQuicInbound()
	vless.StreamSettings = `{"network":"tcp","security":"tls","finalmask":{"udp":[{"type":"gecko","settings":{"password":"x"}}]}}`
	if err := validateSidecarInbound(vless, []int{0}); err == nil ||
		!strings.Contains(err.Error(), "only supported on Hysteria2") {
		t.Errorf("vless+gecko: err = %v", err)
	}
}
