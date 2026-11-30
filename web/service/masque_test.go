package service

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// MASQUE render shape (inbound phase 2.4): the stored settings are the
// panel's (email + password), the core's are not (email + pass, plus the
// address pool it cannot boot without). applyMasqueClients is the bridge,
// and these tests pin both halves of it — the rename and the normalising —
// because each fails silently in a different direction: a missing rename
// leaves every user with an empty password in the core, and a missing pool
// default makes the core refuse the whole config, every inbound included.

func TestApplyMasqueClientsRenamesPasswordToPass(t *testing.T) {
	settings := map[string]any{}
	if err := json.Unmarshal([]byte(`{
		"clients": [
			{"email": "alice@example.com", "password": "pw1", "enable": true, "totalGB": 123},
			{"email": "bob@example.com", "password": "pw2", "enable": true}
		],
		"address": ["10.99.0.1/24"],
		"mtu": 1400.0
	}`), &settings); err != nil {
		t.Fatal(err)
	}

	applyMasqueClients(settings, nil)

	clients, _ := settings["clients"].([]any)
	if len(clients) != 2 {
		t.Fatalf("clients = %v, want 2 core users", settings["clients"])
	}
	first, _ := clients[0].(map[string]any)
	if first["email"] != "alice@example.com" || first["pass"] != "pw1" {
		t.Errorf("core user = %v, want email alice@example.com with pass pw1", first)
	}
	if _, leaked := first["password"]; leaked {
		t.Errorf("core user still carries the panel's \"password\" key: %v", first)
	}
	if _, leaked := first["totalGB"]; leaked {
		t.Errorf("core user carries panel bookkeeping keys: %v", first)
	}
	// Operator-chosen pool and MTU pass through untouched.
	if pool, _ := settings["address"].([]any); len(pool) != 1 || pool[0] != "10.99.0.1/24" {
		t.Errorf("address = %v, want the stored pool", settings["address"])
	}
	if settings["mtu"] != 1400.0 {
		t.Errorf("mtu = %v, want 1400", settings["mtu"])
	}
}

func TestApplyMasqueClientsDefaultsPoolAndDropsZeroMTU(t *testing.T) {
	settings := map[string]any{}
	if err := json.Unmarshal([]byte(`{
		"clients": [{"email": "a@b.c", "password": "pw", "enable": true}],
		"mtu": 0.0
	}`), &settings); err != nil {
		t.Fatal(err)
	}

	applyMasqueClients(settings, nil)

	pool, _ := settings["address"].([]any)
	if len(pool) != 2 || pool[0] != "10.14.0.1/24" || pool[1] != "fd14::1/64" {
		t.Errorf("address = %v, want the default pool (the core refuses a masque inbound without one)", settings["address"])
	}
	if _, present := settings["mtu"]; present {
		t.Errorf("mtu 0 must be dropped (it is the stored spelling of the core default), got %v", settings["mtu"])
	}
}

// The enable closure is the render's depletion gate: appendNativeInboundConfigs
// runs the generic filter first, but applyMasqueClients must still honour the
// closure it is handed, because it is also the wireguard bridge's contract and
// a caller relying on it must not be silently ignored.
func TestApplyMasqueClientsHonoursEnabledFor(t *testing.T) {
	settings := map[string]any{}
	if err := json.Unmarshal([]byte(`{
		"clients": [
			{"email": "on@example.com", "password": "pw1", "enable": true},
			{"email": "off@example.com", "password": "pw2", "enable": true},
			{"email": "self@example.com", "password": "pw3", "enable": false}
		]
	}`), &settings); err != nil {
		t.Fatal(err)
	}

	applyMasqueClients(settings, func(email string, entryEnabled bool) bool {
		if email == "off@example.com" {
			return false
		}
		return entryEnabled
	})

	clients, _ := settings["clients"].([]any)
	if len(clients) != 1 {
		t.Fatalf("clients = %v, want only the enabled, non-depleted user", settings["clients"])
	}
	if got := clients[0].(map[string]any)["email"]; got != "on@example.com" {
		t.Errorf("surviving user = %v, want on@example.com", got)
	}
}

func TestNormalizeMasqueStreamForcesTheFixedShape(t *testing.T) {
	stream := map[string]any{
		"network":  "tcp",
		"security": "reality",
		"tlsSettings": map[string]any{
			"serverName": "mq.example.com",
			"alpn":       []any{"h3"},
		},
	}
	normalizeMasqueStream(stream)

	if stream["network"] != "masque" || stream["security"] != "tls" {
		t.Errorf("stream = %s/%s, want masque/tls (the only pair the core accepts)", stream["network"], stream["security"])
	}
	masque, _ := stream["masqueSettings"].(map[string]any)
	if masque == nil || masque["path"] != MasqueDefaultPath {
		t.Errorf("masqueSettings = %v, want the default path filled in", stream["masqueSettings"])
	}
	// The TLS block is the operator's and must survive the fold.
	tls, _ := stream["tlsSettings"].(map[string]any)
	if tls == nil || tls["serverName"] != "mq.example.com" {
		t.Errorf("tlsSettings were not preserved: %v", stream["tlsSettings"])
	}

	// An operator-set path is likewise preserved.
	stream2 := map[string]any{"masqueSettings": map[string]any{"path": "/custom/"}}
	normalizeMasqueStream(stream2)
	if got := stream2["masqueSettings"].(map[string]any)["path"]; got != "/custom/" {
		t.Errorf("path = %v, want the stored /custom/", got)
	}
}

// MASQUE is offered (fix section 4: the bundled core is upstream
// v26.11.9 + the local patch set and carries the masque transport), so
// validation runs the real shape checks in validateMasqueSettings:
// well-formed blobs pass, and the values whose failure mode is "the
// core refuses the WHOLE config" (a bad pool prefix) are caught here.
func TestValidateMasqueSettings(t *testing.T) {
	for _, blob := range []string{
		`{}`,
		`{"address": ["10.14.0.1/24", "fd14::1/64"], "mtu": 0}`,
		`{"clients": [{"email": "alice@example.com", "password": "pw"}]}`,
	} {
		if err := ValidateProtocolSettings(model.MASQUE, blob); err != nil {
			t.Errorf("ValidateProtocolSettings(%s) = %v, want nil (masque is offered)", blob, err)
		}
	}
	err := ValidateProtocolSettings(model.MASQUE, `{"address": ["not-a-prefix"]}`)
	if err == nil {
		t.Error("ValidateProtocolSettings(bad prefix) = nil, want the prefix rejection")
	} else if !strings.Contains(err.Error(), "not an IP prefix") {
		t.Errorf("ValidateProtocolSettings(bad prefix) = %v, want it to name the prefix problem", err)
	}
}

// The create path itself (AddInbound, via NormalizeInboundSettings and
// validateInboundConfig) must accept a masque inbound now that the
// bundled core can run it.
func TestMasqueCreateIsAccepted(t *testing.T) {
	svc := newInboundDB(t)
	in := &model.Inbound{
		UserId: 1, Remark: "t-masque", Port: 25216,
		Protocol: model.MASQUE, Enable: true,
		Settings: `{"clients":[{"password":"pw","email":"a16","enable":false}]}`,
		Tag:      "inbound-masque",
	}
	if _, _, err := svc.AddInbound(in); err != nil {
		t.Fatalf("AddInbound refused a masque inbound the bundled core can run: %v", err)
	}
}

// The render pin, inverted from the 2.4-reversal days: a stored masque
// row must REACH the core config (the bundled core has the transport),
// rendered through the bridge — panel-shaped clients rewritten to the
// core's email+pass shape — and its neighbours render beside it.
func TestMasqueInboundIsRendered(t *testing.T) {
	xs := &XrayService{}
	cfg := &xray.Config{}
	mq := &model.Inbound{
		Id: 91, Tag: "inbound-10446", Port: 10446, Protocol: model.MASQUE, Enable: true,
		Settings:       `{"clients":[{"email":"a@b.c","password":"pw","enable":true}],"address":["10.14.0.1/24","fd14::1/64"]}`,
		StreamSettings: `{"network":"masque","security":"tls","masqueSettings":{"path":"/.well-known/masque/ip/*/*/"},"tlsSettings":{"certificates":[{"certificateFile":"/tmp/c.crt","keyFile":"/tmp/c.key"}]}}`,
	}
	tcp := &model.Inbound{
		Id: 92, Tag: "inbound-25201", Port: 25201, Protocol: model.VLESS, Enable: true,
		Settings:       `{"clients":[{"id":"3fa85f64-5717-4562-b3fc-2c963f66afa6","email":"v@b.c","enable":true}]}`,
		StreamSettings: `{"network":"tcp","security":"none"}`,
	}
	if err := xs.appendNativeInboundConfigs(cfg, []*model.Inbound{mq, tcp}, map[string]bool{}); err != nil {
		t.Fatalf("appendNativeInboundConfigs: %v", err)
	}
	if len(cfg.InboundConfigs) != 2 {
		t.Fatalf("rendered %d inbounds, want both the masque row and its vless neighbour", len(cfg.InboundConfigs))
	}
	if cfg.InboundConfigs[0].Tag != "inbound-10446" {
		t.Fatalf("first rendered inbound = %s, want the masque row (inbound-10446)", cfg.InboundConfigs[0].Tag)
	}
	raw, err := json.Marshal(cfg.InboundConfigs[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"pass":"pw"`) {
		t.Errorf("rendered masque settings do not carry the bridged pass field: %s", raw)
	}
}

// The defaults table is what an API create that omits the pool is judged
// and stored on: it must carry the pool (the core cannot boot the inbound
// without it) and no seeded account.
func TestMasqueDefaultsCarryThePool(t *testing.T) {
	filled, err := FillSettingsDefaults(model.MASQUE, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(filled), &got); err != nil {
		t.Fatal(err)
	}
	pool, _ := got["address"].([]any)
	if len(pool) != 2 || pool[0] != "10.14.0.1/24" || pool[1] != "fd14::1/64" {
		t.Errorf("default address = %v, want the default pool", got["address"])
	}
	if clients, _ := got["clients"].([]any); len(clients) != 0 {
		t.Errorf("default clients = %v, want none seeded", got["clients"])
	}
}
