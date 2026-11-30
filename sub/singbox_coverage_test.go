package sub

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Sing-box coverage for the Xray-native newcomers: anytls, tuic and
// naive gain outbounds; masque stays withheld because the pinned
// sing-box (v1.14.6) has no MASQUE outbound type at all. Naive rides
// the engine's with_naive_outbound + with_purego build (Cronet from
// libcronet.so); its entry pins the Cronet-shaped TLS block — no
// insecure/ALPN/uTLS (hard errors there), the self-signed server
// certificate pinned as a trusted root instead. TUIC's entry also
// pins the repair that makes it reachable: its stream network name
// ("tuic") used to fall into the transport switch's default nil
// case, so the protocol case that already existed never produced an
// entry.

func coverageClient() model.Client {
	return model.Client{
		ID: hostTestUUID, Email: hostTestEmail, Enable: true, SubID: "sub1",
		Password: "pw123",
	}
}

// coverageInbound seeds an inbound with the given protocol/settings
// and returns it shaped for getOutbounds.
func coverageInbound(t *testing.T, protocol model.Protocol, settings, stream string) *model.Inbound {
	t.Helper()
	ib := hostTestInbound(t, stream)
	ib.Protocol = protocol
	ib.Settings = settings
	if err := database.GetDB().Model(model.Inbound{}).Where("id = ?", ib.Id).
		Updates(map[string]any{"protocol": string(protocol), "settings": settings}).Error; err != nil {
		t.Fatalf("shape inbound: %v", err)
	}
	return ib
}

func tlsOf(t *testing.T, ob map[string]any) map[string]any {
	t.Helper()
	tls, _ := ob["tls"].(map[string]any)
	if tls == nil {
		t.Fatalf("outbound carries no tls block: %v", ob)
	}
	if tls["enabled"] != true {
		t.Fatalf("tls not enabled: %v", tls)
	}
	return tls
}

const coverageSelfSignedStream = `{"network":"tcp","security":"tls","tlsSettings":{"serverName":"localhost","certificates":[{"certificate":` + fixSelfSignedCertLines + `,"key":[]}]}}`

func TestSingboxAnytlsSelfSigned(t *testing.T) {
	ib := coverageInbound(t, model.ANYTLS, `{"clients":[]}`, coverageSelfSignedStream)
	svc := NewSubSingboxService(hostTestService())
	obs := svc.getOutbounds(ib, coverageClient(), "panel.example")
	if len(obs) != 1 {
		t.Fatalf("want 1 outbound, got %d: %v", len(obs), obs)
	}
	ob := obs[0]
	if ob["type"] != "anytls" || ob["password"] != "pw123" {
		t.Fatalf("anytls outbound wrong: %v", ob)
	}
	tls := tlsOf(t, ob)
	if tls["server_name"] != "localhost" {
		t.Fatalf("anytls server_name wrong: %v", tls)
	}
	if tls["insecure"] != true {
		t.Fatalf("self-signed anytls must carry tls.insecure: %v", tls)
	}
}

func TestSingboxAnytlsGenuineCertNoInsecure(t *testing.T) {
	stream := `{"network":"tcp","security":"tls","tlsSettings":{"serverName":"real.example.com","certificates":[{"certificate":` + fixCASignedCertLines + `,"key":[]}]}}`
	ib := coverageInbound(t, model.ANYTLS, `{"clients":[]}`, stream)
	svc := NewSubSingboxService(hostTestService())
	obs := svc.getOutbounds(ib, coverageClient(), "panel.example")
	if len(obs) != 1 {
		t.Fatalf("want 1 outbound, got %d: %v", len(obs), obs)
	}
	tls := tlsOf(t, obs[0])
	if _, present := tls["insecure"]; present {
		t.Fatalf("CA-signed anytls must NOT carry tls.insecure: %v", tls)
	}
}

func TestSingboxTuicEntry(t *testing.T) {
	// The live stored shape: congestion control rides the inbound
	// settings, the stream network is literally "tuic".
	settings := `{"congestionControl":"bbr","clients":[]}`
	stream := `{"network":"tuic","security":"tls","tuicSettings":{"congestionControl":"bbr","udpRelayMode":"native","zeroRttHandshake":false},"tlsSettings":{"certificates":[{"certificate":` + fixSelfSignedCertLines + `,"key":[]}]}}`
	ib := coverageInbound(t, model.TUIC, settings, stream)
	svc := NewSubSingboxService(hostTestService())
	obs := svc.getOutbounds(ib, coverageClient(), "panel.example")
	if len(obs) != 1 {
		t.Fatalf("want 1 outbound, got %d: %v", len(obs), obs)
	}
	ob := obs[0]
	if ob["type"] != "tuic" || ob["uuid"] != hostTestUUID || ob["password"] != "pw123" {
		t.Fatalf("tuic outbound wrong: %v", ob)
	}
	if ob["congestion_control"] != "bbr" {
		t.Fatalf("tuic congestion_control wrong: %v", ob)
	}
	if ob["udp_relay_mode"] != "native" {
		t.Fatalf("tuic udp_relay_mode wrong: %v", ob)
	}
	tls := tlsOf(t, ob)
	if tls["insecure"] != true {
		t.Fatalf("self-signed tuic must carry tls.insecure: %v", tls)
	}
	alpn, _ := tls["alpn"].([]string)
	if len(alpn) != 1 || alpn[0] != "h3" {
		t.Fatalf("tuic alpn must be pinned to h3: %v", tls)
	}
}

func TestSingboxNaiveEntry(t *testing.T) {
	stream := `{"network":"naive","security":"tls","tlsSettings":{"certificates":[{"certificate":` + fixSelfSignedCertLines + `,"key":[]}]}}`
	ib := coverageInbound(t, model.NAIVE, `{"clients":[]}`, stream)
	svc := NewSubSingboxService(hostTestService())
	obs := svc.getOutbounds(ib, coverageClient(), "panel.example")
	if len(obs) != 1 {
		t.Fatalf("want 1 outbound, got %d: %v", len(obs), obs)
	}
	ob := obs[0]
	if ob["type"] != "naive" || ob["password"] != "pw123" {
		t.Fatalf("naive outbound wrong: %v", ob)
	}
	// No stored username: the email is the Basic-auth name.
	if ob["username"] != hostTestEmail {
		t.Fatalf("naive username must fall back to the email: %v", ob)
	}
	if _, present := ob["quic"]; present {
		t.Fatalf("tcp naive must not carry quic mode: %v", ob)
	}
	tls := tlsOf(t, ob)
	// Cronet hard-rejects insecure/ALPN/uTLS: none may be emitted.
	for _, banned := range []string{"insecure", "alpn", "utls", "reality"} {
		if _, present := tls[banned]; present {
			t.Fatalf("naive tls must not carry %s (Cronet rejects it): %v", banned, tls)
		}
	}
	// The self-signed server cert is pinned as the trusted root, and
	// the SNI is the cert's own name.
	certs, _ := tls["certificate"].([]string)
	if len(certs) != 1 || !strings.Contains(certs[0], "BEGIN CERTIFICATE") {
		t.Fatalf("self-signed naive must pin its certificate: %v", tls)
	}
	if tls["server_name"] != "localhost" {
		t.Fatalf("naive server_name must be the cert name: %v", tls)
	}
}

func TestSingboxNaiveUsernameAndQuic(t *testing.T) {
	stream := `{"network":"naive","security":"tls","tlsSettings":{"certificates":[{"certificate":` + fixSelfSignedCertLines + `,"key":[]}]}}`
	ib := coverageInbound(t, model.NAIVE, `{"network":"udp","clients":[]}`, stream)
	client := coverageClient()
	client.Username = "bob"
	svc := NewSubSingboxService(hostTestService())
	obs := svc.getOutbounds(ib, client, "panel.example")
	if len(obs) != 1 {
		t.Fatalf("want 1 outbound, got %d: %v", len(obs), obs)
	}
	ob := obs[0]
	if ob["username"] != "bob" {
		t.Fatalf("naive must use the stored username: %v", ob)
	}
	if ob["quic"] != true {
		t.Fatalf("udp-only naive must carry quic mode: %v", ob)
	}
}

func TestSingboxNaiveCASigned(t *testing.T) {
	// A genuine CA-issued cert verifies against system roots: no
	// pin, no insecure — the entry must stay clean.
	stream := `{"network":"naive","security":"tls","tlsSettings":{"serverName":"real.example.com","certificates":[{"certificate":` + fixCASignedCertLines + `,"key":[]}]}}`
	ib := coverageInbound(t, model.NAIVE, `{"clients":[]}`, stream)
	svc := NewSubSingboxService(hostTestService())
	obs := svc.getOutbounds(ib, coverageClient(), "panel.example")
	if len(obs) != 1 {
		t.Fatalf("want 1 outbound, got %d: %v", len(obs), obs)
	}
	tls := tlsOf(t, obs[0])
	if _, present := tls["certificate"]; present {
		t.Fatalf("CA-signed naive must not pin a certificate: %v", tls)
	}
	if _, present := tls["insecure"]; present {
		t.Fatalf("CA-signed naive must not carry insecure: %v", tls)
	}
	if tls["server_name"] != "real.example.com" {
		t.Fatalf("CA-signed naive server_name wrong: %v", tls)
	}
}

// TestSingboxNaiveDocumentEngineCheck runs the pinned engine binary
// (corebundle build output, with its libcronet.so) against a full
// generated document carrying a naive outbound: the document must
// load. This is the regression that withheld the entry in the first
// place — an engine without with_naive_outbound FATALs on it.
// Skipped when the engine has not been built in this checkout.
func TestSingboxNaiveDocumentEngineCheck(t *testing.T) {
	engine := filepath.Join("..", "corebundle", "core", runtime.GOARCH, "sing-box")
	lib := filepath.Join("..", "corebundle", "core", runtime.GOARCH, "libcronet.so")
	if _, err := os.Stat(engine); err != nil {
		t.Skipf("engine not built in this checkout: %v", err)
	}
	if _, err := os.Stat(lib); err != nil {
		t.Skipf("libcronet.so not staged in this checkout: %v", err)
	}
	if err := database.InitDB(filepath.Join(t.TempDir(), "naive-engine.db")); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	clientJSON := `"clients":[{"id":"` + hostTestUUID + `","password":"pw123","email":"` + hostTestEmail + `","enable":true,"subId":"sub1"}]`
	stream := `{"network":"naive","security":"tls","tlsSettings":{"certificates":[{"certificate":` + fixSelfSignedCertLines + `,"key":[]}]}}`
	ib := &model.Inbound{
		Remark: "NA", Enable: true, Port: 31007, Protocol: model.NAIVE,
		Tag: "inbound-NA", Settings: "{" + clientJSON + "}", StreamSettings: stream,
	}
	if err := database.GetDB().Create(ib).Error; err != nil {
		t.Fatalf("create naive inbound: %v", err)
	}
	t.Cleanup(func() { database.GetDB().Delete(&model.Inbound{}, ib.Id) })

	svc := NewSubSingboxService(hostTestService())
	raw, _, err := svc.GetSingbox("sub1", "panel.example")
	if err != nil || raw == "" {
		t.Fatalf("GetSingbox: raw=%q err=%v", raw, err)
	}
	dir := t.TempDir()
	for src, name := range map[string]string{engine: "sing-box", lib: "libcronet.so"} {
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatalf("read %s: %v", src, err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o755); err != nil {
			t.Fatalf("stage %s: %v", name, err)
		}
	}
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(raw), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	out, err := exec.Command(filepath.Join(dir, "sing-box"), "check", "-c", cfgPath).CombinedOutput()
	if err != nil {
		t.Fatalf("engine check failed on a document with a naive outbound: %v\n%s", err, out)
	}
}

func TestSingboxMasqueWithheld(t *testing.T) {
	// Deliberate: the pinned sing-box has no masque outbound type, so
	// the generator emits nothing rather than a shape that cannot
	// connect. The account is delivered by the raw and JSON subs.
	stream := `{"network":"masque","security":"tls","tlsSettings":{"alpn":["h3"],"certificates":[{"certificate":` + fixSelfSignedCertLines + `,"key":[]}]}}`
	ib := coverageInbound(t, model.MASQUE, `{"address":["10.14.0.1/24"],"clients":[]}`, stream)
	svc := NewSubSingboxService(hostTestService())
	if obs := svc.getOutbounds(ib, coverageClient(), "panel.example"); len(obs) != 0 {
		t.Fatalf("masque must yield no sing-box outbound, got %v", obs)
	}
}

func TestSingboxCoverageDocument(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "coverage.db")); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	clientJSON := `"clients":[{"id":"` + hostTestUUID + `","password":"pw123","email":"` + hostTestEmail + `","enable":true,"subId":"sub1"}]`
	seed := func(remark string, port int, protocol model.Protocol, settings, stream string) {
		ib := &model.Inbound{
			Remark: remark, Enable: true, Port: port, Protocol: protocol,
			Tag:            "inbound-" + remark,
			Settings:       settings,
			StreamSettings: stream,
		}
		if err := database.GetDB().Create(ib).Error; err != nil {
			t.Fatalf("create %s inbound: %v", remark, err)
		}
		t.Cleanup(func() { database.GetDB().Delete(&model.Inbound{}, ib.Id) })
	}
	tlsStream := func(network string) string {
		return `{"network":"` + network + `","security":"tls","tlsSettings":{"certificates":[{"certificate":` + fixSelfSignedCertLines + `,"key":[]}]}}`
	}
	seed("AT", 31005, model.ANYTLS, "{"+clientJSON+"}", tlsStream("tcp"))
	seed("TU", 31006, model.TUIC, "{"+clientJSON+"}", tlsStream("tuic"))
	seed("NA", 31007, model.NAIVE, "{"+clientJSON+"}", tlsStream("naive"))
	seed("MA", 31011, model.MASQUE, `{"address":["10.14.0.1/24"],`+clientJSON+"}", tlsStream("masque"))
	seed("TJ", 31003, model.Trojan, "{"+clientJSON+`,"fallbacks":[]}`, tlsStream("tcp"))

	svc := NewSubSingboxService(hostTestService())
	raw, _, err := svc.GetSingbox("sub1", "panel.example")
	if err != nil || raw == "" {
		t.Fatalf("GetSingbox: raw=%q err=%v", raw, err)
	}
	cfg := parseSingbox(t, raw)
	types := map[string]bool{}
	for _, ob := range singboxProxies(t, cfg) {
		types[ob["type"].(string)] = true
	}
	for _, want := range []string{"anytls", "tuic", "naive", "trojan"} {
		if !types[want] {
			t.Errorf("document missing %s outbound: %v", want, cfg["outbounds"])
		}
	}
	if types["masque"] {
		t.Errorf("document must not contain a masque outbound: %v", cfg["outbounds"])
	}
}
