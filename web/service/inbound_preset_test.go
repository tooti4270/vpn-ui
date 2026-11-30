package service

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
)

// Inbound presets (2.6): built-ins are always on the shelf, customs are
// stored in the "inboundPresets" setting, and no preset may carry an
// account — settings.clients is stripped on save because an email is a
// panel-wide identity.

func presetSvc(t *testing.T) *InboundPresetService {
	t.Helper()
	if err := database.InitDB(filepath.Join(t.TempDir(), "test.db")); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	return &InboundPresetService{}
}

func TestBuiltinPresetsCoverTheRequiredCombos(t *testing.T) {
	builtins := BuiltinPresets()
	want := map[string]string{
		"VLESS + REALITY (TCP)": "vless",
		"VLESS + WS + TLS":      "vless",
		"VMess + WS + TLS":      "vmess",
		"Trojan + TLS":          "trojan",
		"Hysteria2":             "hysteria",
		"Shadowsocks":           "shadowsocks",
		"WireGuard":             "wireguard",
	}
	if len(builtins) != len(want) {
		t.Fatalf("builtins: got %d, want %d", len(builtins), len(want))
	}
	for _, p := range builtins {
		protocol, ok := want[p.Name]
		if !ok {
			t.Fatalf("unexpected builtin %q", p.Name)
		}
		var snap map[string]any
		if err := json.Unmarshal([]byte(p.Data), &snap); err != nil {
			t.Fatalf("builtin %q data is not JSON: %v", p.Name, err)
		}
		if snap["protocol"] != protocol {
			t.Fatalf("builtin %q protocol: got %v want %s", p.Name, snap["protocol"], protocol)
		}
		// Every snapshot must survive the sanitizer unchanged in shape:
		// the same path a custom preset takes.
		if _, err := SanitizePresetData(p.Data); err != nil {
			t.Fatalf("builtin %q fails sanitization: %v", p.Name, err)
		}
	}
	// The REALITY preset really is REALITY over TCP, and the WS ones
	// really are ws+tls — a shelf entry that pre-fills the wrong combo is
	// worse than none.
	for _, p := range builtins {
		var snap struct {
			Stream map[string]any `json:"streamSettings"`
		}
		_ = json.Unmarshal([]byte(p.Data), &snap)
		switch p.Name {
		case "VLESS + REALITY (TCP)":
			if snap.Stream["network"] != "tcp" || snap.Stream["security"] != "reality" {
				t.Fatalf("REALITY preset stream: %v", snap.Stream)
			}
		case "VLESS + WS + TLS", "VMess + WS + TLS":
			if snap.Stream["network"] != "ws" || snap.Stream["security"] != "tls" {
				t.Fatalf("%s stream: %v", p.Name, snap.Stream)
			}
		}
	}
}

func TestCustomPresetSaveListDelete(t *testing.T) {
	svc := presetSvc(t)
	data := `{"protocol":"vless","settings":{"clients":[{"email":"a@b.c","id":"x"}],"decryption":"none"},"streamSettings":{"network":"ws"},"sniffing":{}}`
	if err := svc.SavePreset("My WS", data); err != nil {
		t.Fatalf("SavePreset: %v", err)
	}
	list, err := svc.ListPresets()
	if err != nil {
		t.Fatal(err)
	}
	var mine *InboundPreset
	for i := range list {
		if list[i].Name == "My WS" {
			mine = &list[i]
		}
	}
	if mine == nil {
		t.Fatal("saved preset not on the shelf")
	}
	if mine.Builtin {
		t.Fatal("custom preset marked built-in")
	}
	if strings.Contains(mine.Data, "a@b.c") || strings.Contains(mine.Data, `"clients"`) {
		t.Fatalf("clients were not stripped from the stored preset: %s", mine.Data)
	}
	// Upsert by name replaces rather than duplicates.
	if err := svc.SavePreset("My WS", `{"protocol":"trojan","settings":{},"streamSettings":{},"sniffing":{}}`); err != nil {
		t.Fatal(err)
	}
	list, _ = svc.ListPresets()
	count := 0
	for _, p := range list {
		if p.Name == "My WS" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("upsert duplicated the preset: %d copies", count)
	}
	if err := svc.DeletePreset("My WS"); err != nil {
		t.Fatalf("DeletePreset: %v", err)
	}
	if err := svc.DeletePreset("My WS"); err == nil {
		t.Fatal("deleting a missing preset did not error")
	}
}

func TestPresetRefusals(t *testing.T) {
	svc := presetSvc(t)
	if err := svc.SavePreset("VLESS + REALITY (TCP)", `{"protocol":"vless"}`); err == nil {
		t.Fatal("a custom preset took a built-in's name")
	}
	if err := svc.SavePreset("  ", `{"protocol":"vless"}`); err == nil {
		t.Fatal("empty name accepted")
	}
	if err := svc.SavePreset("x", `not json`); err == nil {
		t.Fatal("invalid JSON accepted")
	}
	if err := svc.SavePreset("x", `{"settings":{}}`); err == nil {
		t.Fatal("snapshot without a protocol accepted")
	}
	if err := svc.DeletePreset("Hysteria2"); err == nil {
		t.Fatal("deleting a built-in did not error")
	}
}
