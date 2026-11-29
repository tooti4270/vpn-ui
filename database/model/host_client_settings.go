package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Per-host client settings (inbound phase 1.4): the JSON stored in
// InboundHost.ClientSettings. The shapes deliberately mirror the fork's
// existing subscription shapes so no parallel vocabulary is invented:
//
//   - Mux mirrors the panel-global sub-JSON mux object (Settings →
//     Subscription → Mux): {enabled, concurrency, xudpConcurrency,
//     xudpProxyUDP443} — exactly the keys web/html/settings.html edits
//     in allSetting.subJsonMux.
//   - Fragment mirrors the sub-JSON fragment object (subJsonFragment):
//     {enabled, packets, length, interval, maxSplit}.
//   - Noise mirrors one sub-JSON noises entry (subJsonNoises):
//     {type, packet, delay, applyTo}; a host carries a LIST of them.
//   - ECH mirrors the TLS client shape the fork already uses:
//     tls.settings.echConfigList becomes {enabled, configList,
//     queryServerName} here (queryServerName is the optional SNI the
//     ECH config is queried for; empty in most deployments).
//   - FinalMask is the fork's stream finalmask object verbatim
//     ({tcp:[...], udp:[...], quicParams:{...}}), stored as raw JSON
//     and validated only as "a JSON object" — the delivery layer runs
//     it through the same normalizeFinalMask the inbound's own
//     finalmask goes through.
//
// Every group is optional and carries its own Enabled flag: an absent
// or disabled group changes nothing, and an empty ClientSettings
// string is exactly the pre-1.4 behaviour.
type HostMuxSettings struct {
	Enabled         bool   `json:"enabled"`
	Concurrency     int    `json:"concurrency,omitempty"`
	XudpConcurrency int    `json:"xudpConcurrency,omitempty"`
	XudpProxyUDP443 string `json:"xudpProxyUDP443,omitempty"`
}

type HostFragmentSettings struct {
	Enabled  bool   `json:"enabled"`
	Packets  string `json:"packets,omitempty"`
	Length   string `json:"length,omitempty"`
	Interval string `json:"interval,omitempty"`
	MaxSplit string `json:"maxSplit,omitempty"`
}

// HostNoiseEntry mirrors one entry of the sub-JSON noises array.
type HostNoiseEntry struct {
	Type    string `json:"type"`
	Packet  string `json:"packet"`
	Delay   string `json:"delay,omitempty"`
	ApplyTo string `json:"applyTo,omitempty"`
}

type HostNoiseSettings struct {
	Enabled bool             `json:"enabled"`
	Entries []HostNoiseEntry `json:"entries,omitempty"`
}

type HostECHSettings struct {
	Enabled         bool   `json:"enabled"`
	ConfigList      string `json:"configList,omitempty"`
	QueryServerName string `json:"queryServerName,omitempty"`
}

// HostClientSettings is the parsed form of InboundHost.ClientSettings.
type HostClientSettings struct {
	Mux       *HostMuxSettings      `json:"mux,omitempty"`
	Fragment  *HostFragmentSettings `json:"fragment,omitempty"`
	Noise     *HostNoiseSettings    `json:"noise,omitempty"`
	ECH       *HostECHSettings      `json:"ech,omitempty"`
	FinalMask json.RawMessage       `json:"finalmask,omitempty"`
}

// ParseHostClientSettings parses and validates a ClientSettings JSON
// string. "" (and "null"/"{}") parse to (nil, nil): no settings.
// Malformed JSON or an out-of-vocabulary value is a clean error the
// host CRUD surfaces to the operator instead of storing a blob every
// delivery format would then have to guess at.
func ParseHostClientSettings(raw string) (*HostClientSettings, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" {
		return nil, nil
	}
	var cs HostClientSettings
	dec := json.NewDecoder(strings.NewReader(raw))
	if err := dec.Decode(&cs); err != nil {
		return nil, fmt.Errorf("clientSettings: invalid JSON: %w", err)
	}
	if dec.More() {
		return nil, errors.New("clientSettings: trailing data after JSON object")
	}
	if err := cs.Validate(); err != nil {
		return nil, err
	}
	if cs.Mux == nil && cs.Fragment == nil && cs.Noise == nil && cs.ECH == nil && len(cs.FinalMask) == 0 {
		return nil, nil
	}
	return &cs, nil
}

// Validate checks the parsed settings against the vocabularies the
// fork's own sub-JSON settings use.
func (cs *HostClientSettings) Validate() error {
	if cs == nil {
		return nil
	}
	if m := cs.Mux; m != nil {
		if m.Concurrency < -1 || m.Concurrency > 1024 {
			return errors.New("clientSettings.mux.concurrency out of range (-1..1024)")
		}
		if m.XudpConcurrency < -1 || m.XudpConcurrency > 1024 {
			return errors.New("clientSettings.mux.xudpConcurrency out of range (-1..1024)")
		}
		switch m.XudpProxyUDP443 {
		case "", "reject", "allow", "skip":
		default:
			return fmt.Errorf("clientSettings.mux.xudpProxyUDP443 %q is not reject/allow/skip", m.XudpProxyUDP443)
		}
	}
	if n := cs.Noise; n != nil {
		for i, e := range n.Entries {
			switch e.Type {
			case "rand", "base64", "str", "hex":
			default:
				return fmt.Errorf("clientSettings.noise.entries[%d].type %q is not rand/base64/str/hex", i, e.Type)
			}
			switch e.ApplyTo {
			case "", "ip", "ipv4", "ipv6":
			default:
				return fmt.Errorf("clientSettings.noise.entries[%d].applyTo %q is not ip/ipv4/ipv6", i, e.ApplyTo)
			}
		}
	}
	if len(cs.FinalMask) > 0 {
		var fm map[string]any
		if err := json.Unmarshal(cs.FinalMask, &fm); err != nil {
			return fmt.Errorf("clientSettings.finalmask: must be a JSON object: %w", err)
		}
	}
	return nil
}

// MuxRaw returns the Xray mux object for this host (the sub-JSON mux
// shape), or nil when mux is absent/disabled.
func (cs *HostClientSettings) MuxRaw() json.RawMessage {
	if cs == nil || cs.Mux == nil || !cs.Mux.Enabled {
		return nil
	}
	b, err := json.Marshal(cs.Mux)
	if err != nil {
		return nil
	}
	return b
}

// FragmentRaw returns the freedom-outbound fragment object (the
// sub-JSON fragment shape, without the Enabled flag), or nil.
func (cs *HostClientSettings) FragmentRaw() json.RawMessage {
	if cs == nil || cs.Fragment == nil || !cs.Fragment.Enabled {
		return nil
	}
	m := map[string]any{}
	if cs.Fragment.Packets != "" {
		m["packets"] = cs.Fragment.Packets
	}
	if cs.Fragment.Length != "" {
		m["length"] = cs.Fragment.Length
	}
	if cs.Fragment.Interval != "" {
		m["interval"] = cs.Fragment.Interval
	}
	if cs.Fragment.MaxSplit != "" {
		m["maxSplit"] = cs.Fragment.MaxSplit
	}
	if len(m) == 0 {
		return nil
	}
	b, _ := json.Marshal(m)
	return b
}

// NoisesRaw returns the freedom-outbound noises array (the sub-JSON
// noises shape), or nil.
func (cs *HostClientSettings) NoisesRaw() json.RawMessage {
	if cs == nil || cs.Noise == nil || !cs.Noise.Enabled || len(cs.Noise.Entries) == 0 {
		return nil
	}
	b, _ := json.Marshal(cs.Noise.Entries)
	return b
}

// FinalMaskMap returns the finalmask as a map for the delivery layer's
// normalize/marshal helpers, or nil.
func (cs *HostClientSettings) FinalMaskMap() map[string]any {
	if cs == nil || len(cs.FinalMask) == 0 {
		return nil
	}
	var fm map[string]any
	if err := json.Unmarshal(cs.FinalMask, &fm); err != nil {
		return nil
	}
	return fm
}
