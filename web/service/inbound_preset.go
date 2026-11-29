package service

import (
	"encoding/json"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/util/common"
)

// Inbound presets (inbound phase 2.6).
//
// A preset is a JSON snapshot of the inbound FORM's own model —
// {protocol, settings, streamSettings, sniffing} as objects — and nothing
// else. Applying one is the edit-load path with the snapshot standing in
// for a stored row (DBInbound -> toInbound -> Inbound.fromJson in the
// browser), so a preset can express exactly what the form can, no more,
// and it pre-fills rather than creates: the operator still reviews and
// presses Create.
//
// Storage is the lightest thing that fits the panel's patterns: ONE
// settings row ("inboundPresets", a JSON array of {name, data}), the same
// blob-in-a-setting shape the Xray template itself uses. Presets are
// per-panel, never per-reseller, and carry NO accounts: settings.clients
// is stripped on save, because an account email is a panel-wide identity
// and a preset that duplicated one onto every inbound it touched would
// corrupt accounting the moment it was applied twice.
//
// Built-ins live in code (below) and are served merged ahead of the
// customs; they cannot be overwritten or deleted, only shadowed by
// nothing — a custom preset may not take a built-in's name.

const inboundPresetsKey = "inboundPresets"

// maxPresetBytes caps one snapshot. A full form state with certificates
// is a few KB; 256KB is generous headroom that still keeps a paste-bomb
// out of the settings table.
const maxPresetBytes = 256 * 1024

type InboundPreset struct {
	Name    string `json:"name"`
	Data    string `json:"data"`
	Builtin bool   `json:"builtin"`
}

type InboundPresetService struct{}

// builtinPreset builds one built-in from its parts so the snapshots below
// stay readable. Clients are empty by construction.
func builtinPreset(name, protocol string, settings, stream map[string]any) InboundPreset {
	snap := map[string]any{
		"protocol":       protocol,
		"settings":       settings,
		"streamSettings": stream,
		"sniffing":       map[string]any{},
	}
	raw, _ := json.Marshal(snap)
	return InboundPreset{Name: name, Data: string(raw), Builtin: true}
}

// BuiltinPresets is the factory shelf: the combinations an operator
// reaches for, each pre-filling protocol + transport + security + the
// standard fields of the combo. Secrets a preset cannot know (REALITY
// keys, certificates, passwords) are left for the form's own generators —
// the operator fills them before saving, which is the point of pre-fill.
func BuiltinPresets() []InboundPreset {
	return []InboundPreset{
		builtinPreset("VLESS + REALITY (TCP)", "vless",
			map[string]any{"clients": []any{}, "decryption": "none", "flow": "xtls-rprx-vision"},
			map[string]any{
				"network": "tcp", "security": "reality",
				"realitySettings": map[string]any{
					"show": false, "dest": "www.microsoft.com:443",
					"serverNames": []any{"www.microsoft.com"},
					"privateKey":  "", "shortIds": []any{""},
				},
				"tcpSettings": map[string]any{"acceptProxyProtocol": false, "header": map[string]any{"type": "none"}},
			}),
		builtinPreset("VLESS + WS + TLS", "vless",
			map[string]any{"clients": []any{}, "decryption": "none"},
			map[string]any{
				"network": "ws", "security": "tls",
				"wsSettings":  map[string]any{"path": "/", "host": ""},
				"tlsSettings": map[string]any{"serverName": "", "alpn": []any{"http/1.1"}},
			}),
		builtinPreset("VMess + WS + TLS", "vmess",
			map[string]any{"clients": []any{}},
			map[string]any{
				"network": "ws", "security": "tls",
				"wsSettings":  map[string]any{"path": "/", "host": ""},
				"tlsSettings": map[string]any{"serverName": "", "alpn": []any{"http/1.1"}},
			}),
		builtinPreset("Trojan + TLS", "trojan",
			map[string]any{"clients": []any{}},
			map[string]any{
				"network": "tcp", "security": "tls",
				"tlsSettings": map[string]any{"serverName": "", "alpn": []any{"http/1.1"}},
				"tcpSettings": map[string]any{"acceptProxyProtocol": false, "header": map[string]any{"type": "none"}},
			}),
		builtinPreset("Hysteria2", "hysteria",
			map[string]any{"clients": []any{}, "version": 2},
			map[string]any{
				"network": "hysteria", "security": "tls",
				"tlsSettings": map[string]any{"serverName": "", "alpn": []any{"h3"}},
			}),
		builtinPreset("Shadowsocks", "shadowsocks",
			map[string]any{"clients": []any{}, "method": "2022-blake3-aes-128-gcm", "password": "", "network": "tcp,udp"},
			map[string]any{"network": "tcp", "security": "none"}),
		builtinPreset("WireGuard", "wireguard",
			map[string]any{"clients": []any{}},
			map[string]any{}),
	}
}

// SanitizePresetData validates a snapshot and returns it re-marshalled
// with settings.clients removed. Exported for tests and for any future
// import path: every write of a preset goes through here.
func SanitizePresetData(data string) (string, error) {
	if len(data) > maxPresetBytes {
		return "", common.NewErrorf("preset is too large (%d bytes, limit %d)", len(data), maxPresetBytes)
	}
	var snap map[string]any
	if err := json.Unmarshal([]byte(data), &snap); err != nil {
		return "", common.NewError("preset is not valid JSON:", err)
	}
	protocol, _ := snap["protocol"].(string)
	if strings.TrimSpace(protocol) == "" {
		return "", common.NewError("preset has no protocol")
	}
	if settings, ok := snap["settings"].(map[string]any); ok {
		delete(settings, "clients")
	}
	out, err := json.Marshal(snap)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func (s *InboundPresetService) customPresets() ([]InboundPreset, error) {
	raw, err := (&SettingService{}).getString(inboundPresetsKey)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var stored []InboundPreset
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		return nil, common.NewError("stored inbound presets are invalid:", err)
	}
	for i := range stored {
		stored[i].Builtin = false
	}
	return stored, nil
}

func (s *InboundPresetService) storeCustoms(customs []InboundPreset) error {
	raw, err := json.Marshal(customs)
	if err != nil {
		return err
	}
	return (&SettingService{}).saveSetting(inboundPresetsKey, string(raw))
}

// ListPresets is the whole shelf: built-ins first, then customs.
func (s *InboundPresetService) ListPresets() ([]InboundPreset, error) {
	customs, err := s.customPresets()
	if err != nil {
		return nil, err
	}
	out := BuiltinPresets()
	return append(out, customs...), nil
}

// SavePreset upserts a custom preset by name. A built-in's name is
// refused: shadowing one would make the shelf lie about which snapshot a
// name applies.
func (s *InboundPresetService) SavePreset(name, data string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return common.NewError("preset name is empty")
	}
	for _, b := range BuiltinPresets() {
		if strings.EqualFold(b.Name, name) {
			return common.NewErrorf("preset name %q is a built-in", name)
		}
	}
	clean, err := SanitizePresetData(data)
	if err != nil {
		return err
	}
	customs, err := s.customPresets()
	if err != nil {
		return err
	}
	replaced := false
	for i := range customs {
		if strings.EqualFold(customs[i].Name, name) {
			customs[i] = InboundPreset{Name: name, Data: clean}
			replaced = true
			break
		}
	}
	if !replaced {
		customs = append(customs, InboundPreset{Name: name, Data: clean})
	}
	return s.storeCustoms(customs)
}

// DeletePreset removes a custom preset. Built-ins are not in the store,
// so deleting one lands on "not found" — the handler phrases it.
func (s *InboundPresetService) DeletePreset(name string) error {
	name = strings.TrimSpace(name)
	customs, err := s.customPresets()
	if err != nil {
		return err
	}
	kept := customs[:0:0]
	found := false
	for _, p := range customs {
		if strings.EqualFold(p.Name, name) {
			found = true
			continue
		}
		kept = append(kept, p)
	}
	if !found {
		return common.NewErrorf("preset %q not found", name)
	}
	return s.storeCustoms(kept)
}
