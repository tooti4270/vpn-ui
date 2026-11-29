package service

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// Sing-box sidecar (inbound phase 2.5) — QUIC + plain HTTP transports.
//
// The bundled Xray core removed both transports (QUIC in core v24.9.7, HTTP
// in v24.12.15) and an inbound the core rejects takes the WHOLE core down, so
// vless/vmess/trojan inbounds whose stream network is "quic" or "http" are
// EXCLUDED from the Xray render (see appendNativeInboundConfigs) and served
// here instead: one panel-managed sing-box child process (self-built with
// the with_v2ray_api tag — build/singbox/build.sh) rendering all of them
// into one config. The panel owns the process end to end: render →
// `sing-box check` → SIGHUP reload (proven in-process) or start; a bad
// render never touches the running process.
//
// The same vertical also serves the protocols the core never had
// (shadowtls, snell — phase 2.9) and, since fix section 1, Hysteria2
// inbounds whose obfs is gecko: the core rejects the gecko finalmask
// outright ("unknown config id: gecko") while sing-box's hysteria2
// speaks it natively, so a Hy2 inbound selecting gecko in its UDP masks
// is rendered here instead of into Xray. Salamander and no-obfs Hy2
// stay on the core exactly as before.
//
// Limits on sidecar inbounds (fix section 2): the patched Xray core's
// limiter never sees this traffic, so the panel enforces what it can
// itself, in web/service/sidecar_limits.go. The per-client IP limit IS
// enforced: a worker polls the Clash API connection view the render
// below enables (loopback only) and closes over-limit connections per
// the inbound's strategy — attribution is exact because the panel's own
// sing-box build carries the clashapi-user patch exposing the account
// name per connection (build/singbox/build.sh). The speed limit is
// enforced as a per-INBOUND aggregate cap on the inbound's port via tc
// shaping (sidecar_shape.go): sing-box has no per-user rate limiter, so
// per-client rates and per-client overrides do not apply here — the
// form hints say exactly this. Everything panel-level — quotas, expiry,
// disable, reseller ownership, the inbound coefficient — works, because
// accounting folds through the same AddTraffic path as Xray's (see
// CollectSingboxTraffic in web/job).

// SingboxAPIPort is the loopback port of the sidecar's v2ray_api
// StatsService (experimental.v2ray_api.listen). Loopback only, always.
const SingboxAPIPort = 10085

// SingboxClashPort is the loopback port of the sidecar's Clash API
// (experimental.clash_api.external_controller). Loopback only, always:
// the connection view names every live session's account and source
// address, and DELETE /connections/{id} is the IP-limit worker's cut
// primitive (sidecar_limits.go), so this surface must never leave the
// box. No secret is configured, matching the v2ray_api listener beside
// it: loopback is the access control.
const SingboxClashPort = 10086

// singboxProcName is the ProcManager-style name used in log lines.
const singboxProcName = "sing-box"

// Sidecar protocols: only these may ride quic/http.
func isSidecarProtocol(p model.Protocol) bool {
	switch p {
	case model.VLESS, model.VMESS, model.Trojan:
		return true
	}
	return false
}

// hysteriaObfs is one parsed UDP mask of a hysteria stream's finalmask.
// Packet sizes are the panel spellings (minPacketSize/maxPacketSize in
// the stored finalmask JSON); zero means "client default".
type hysteriaObfs struct {
	Type          string
	Password      string
	MinPacketSize int
	MaxPacketSize int
}

// hysteriaObfsOf returns the hysteria obfs mask of the given type from
// an inbound's stream finalmask, if it carries one.
func hysteriaObfsOf(inbound *model.Inbound, maskType string) (hysteriaObfs, bool) {
	var stream map[string]any
	if err := json.Unmarshal([]byte(inbound.StreamSettings), &stream); err != nil {
		return hysteriaObfs{}, false
	}
	fm, _ := stream["finalmask"].(map[string]any)
	udp, _ := fm["udp"].([]any)
	for _, raw := range udp {
		mask, _ := raw.(map[string]any)
		if mask == nil {
			continue
		}
		if t, _ := mask["type"].(string); t != maskType {
			continue
		}
		ob := hysteriaObfs{Type: maskType}
		settings, _ := mask["settings"].(map[string]any)
		ob.Password, _ = settings["password"].(string)
		if v, ok := settings["minPacketSize"].(float64); ok {
			ob.MinPacketSize = int(v)
		}
		if v, ok := settings["maxPacketSize"].(float64); ok {
			ob.MaxPacketSize = int(v)
		}
		return ob, true
	}
	return hysteriaObfs{}, false
}

// GeckoObfs returns the gecko obfs parameters of an inbound's stream,
// if it selects gecko. Exported for the subscription layer, which must
// keep gecko inbounds out of the Xray-JSON format (no Xray client can
// speak the mask) while delivering it in the link/Clash/sing-box ones.
func GeckoObfs(inbound *model.Inbound) (password string, minPacketSize, maxPacketSize int, ok bool) {
	ob, found := hysteriaObfsOf(inbound, "gecko")
	if !found {
		return "", 0, 0, false
	}
	return ob.Password, ob.MinPacketSize, ob.MaxPacketSize, true
}

// isGeckoHysteria reports whether an inbound is a Hysteria(2) inbound
// whose obfs is gecko — the fix-section-1 sidecar shape. The protocol
// check matters: a gecko mask anywhere else is a save-time error (see
// validateSidecarInbound), never a sidecar inbound.
func isGeckoHysteria(inbound *model.Inbound) bool {
	if inbound == nil || !model.IsHysteria(inbound.Protocol) {
		return false
	}
	_, ok := hysteriaObfsOf(inbound, "gecko")
	return ok
}

// isNativeSidecarProtocol reports whether a protocol is served by the
// sidecar as a whole (not merely carried by it over a transport the core
// dropped): shadowtls and snell have no Xray runtime path at all — the
// core rejects both names — and sing-box speaks both natively (snell
// only since sing-box v1.14, which is why the pin in
// build/singbox/build.sh is v1.14.6). These protocols ignore
// streamSettings entirely: there is no transport or security choice.
func isNativeSidecarProtocol(p model.Protocol) bool {
	return p == model.ShadowTLS || p == model.Snell
}

// SidecarNetwork reports whether a stream network names a sidecar transport.
func SidecarNetwork(network string) bool { return network == "quic" || network == "http" }

// streamNetworkOf extracts streamSettings.network from an inbound row.
func streamNetworkOf(inbound *model.Inbound) string {
	var stream map[string]any
	if err := json.Unmarshal([]byte(inbound.StreamSettings), &stream); err != nil {
		return ""
	}
	n, _ := stream["network"].(string)
	return n
}

// IsSidecarInbound reports whether this inbound belongs to the sing-box
// sidecar set: an ENABLED vless/vmess/trojan inbound on quic/http, a
// native sidecar protocol (shadowtls/snell), or a Hysteria2 inbound
// whose obfs is gecko. The enable flag is part of the set definition so
// a disabled inbound leaves both renders (Xray's renderer also skips
// disabled rows).
func IsSidecarInbound(inbound *model.Inbound) bool {
	if inbound == nil || !inbound.Enable {
		return false
	}
	if isNativeSidecarProtocol(inbound.Protocol) {
		return true
	}
	if isGeckoHysteria(inbound) {
		return true
	}
	return isSidecarProtocol(inbound.Protocol) && SidecarNetwork(streamNetworkOf(inbound))
}

// IsSidecarShaped is IsSidecarInbound without the enable check — the save
// validator's view, which must reject a bad combo even while disabled.
func IsSidecarShaped(inbound *model.Inbound) bool {
	if inbound == nil {
		return false
	}
	if isNativeSidecarProtocol(inbound.Protocol) {
		return true
	}
	if isGeckoHysteria(inbound) {
		return true
	}
	return isSidecarProtocol(inbound.Protocol) && SidecarNetwork(streamNetworkOf(inbound))
}

// validateSidecarInbound enforces the sidecar save rules (called from
// validateInboundConfig for the shape rules, and from Add/UpdateInbound
// once the target set is known for the node capability rule):
//
//   - quic/http on any protocol outside {vless, vmess, trojan} is rejected
//     (checked for EVERY protocol, so e.g. shadowsocks+quic cannot slip in
//     as a silently-Xray-rendered row either — Xray would refuse it and
//     take the core down).
//   - quic requires TLS or REALITY (QUIC is a TLS transport in sing-box).
//   - REALITY is rejected for vmess (sing-box has no vmess REALITY) and
//     for the http transport (REALITY rides raw/vision-style streams).
//   - a node target must pass that node's capability gate for the
//     inbound's engine (fix section 3): a current agent that carries
//     the engine binary. Local-only refusal is gone; incapable-node
//     refusal names the node and the remedy.
func validateSidecarInbound(inbound *model.Inbound, targets []int) error {
	// checkTargets runs the node capability gate (fix section 3) over
	// the inbound's node targets for one engine: since the engines
	// travel, a node target is legal exactly when that node's agent is
	// current and carries the engine. The local target (0) always
	// passes. With targets == nil (shape-only validation) the gate is
	// a no-op — the Add/Update paths re-run this with the real set.
	checkTargets := func(engine string) error {
		for _, t := range targets {
			if t != 0 {
				if err := checkNodeAuxCapability(t, engine); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if inbound.Protocol == model.TrustTunnel {
		// TrustTunnel lives ONLY in its own endpoint daemon — here, or
		// on a node whose agent carries it.
		if err := checkTargets(engineTrustTunnel); err != nil {
			return err
		}
		return ValidateProtocolSettings(inbound.Protocol, inbound.Settings)
	}
	if inbound.Protocol == model.Mieru {
		// Mieru lives ONLY in its own daemon (mita) — here, or on a
		// node whose agent carries it.
		if err := checkTargets(engineMieru); err != nil {
			return err
		}
		return ValidateProtocolSettings(inbound.Protocol, inbound.Settings)
	}
	if isNativeSidecarProtocol(inbound.Protocol) {
		// shadowtls/snell live ONLY in the sing-box engine — here, or
		// on a node whose agent carries it.
		if err := checkTargets(engineSingbox); err != nil {
			return err
		}
		return ValidateProtocolSettings(inbound.Protocol, inbound.Settings)
	}
	if obfs, hasGecko := hysteriaObfsOf(inbound, "gecko"); hasGecko {
		// Gecko obfs (fix section 1) exists ONLY as the hysteria2 mask
		// the sing-box engine serves. On any other protocol the mask
		// would be handed to the Xray core, which rejects the type and
		// refuses the whole config — so it is refused here instead.
		if !model.IsHysteria(inbound.Protocol) {
			return common.NewError(fmt.Sprintf(
				"gecko obfs is only supported on Hysteria2 inbounds (got protocol %q)", string(inbound.Protocol)))
		}
		var stream map[string]any
		_ = json.Unmarshal([]byte(inbound.StreamSettings), &stream)
		if security, _ := stream["security"].(string); security != "tls" {
			return common.NewError("gecko obfs requires TLS security (Hysteria2 is a TLS transport)")
		}
		var hySettings struct {
			Version int `json:"version"`
		}
		_ = json.Unmarshal([]byte(inbound.Settings), &hySettings)
		if hySettings.Version == 1 {
			return common.NewError("gecko obfs requires Hysteria2 (version 2); the sing-box engine has no Hysteria v1 server")
		}
		if obfs.Password == "" {
			return common.NewError("gecko obfs requires a password")
		}
		if _, hasSalamander := hysteriaObfsOf(inbound, "salamander"); hasSalamander {
			return common.NewError("an inbound carries ONE obfs: remove the salamander mask or the gecko mask (gecko runs on the sing-box engine, salamander on the core)")
		}
		if obfs.MinPacketSize < 0 || obfs.MaxPacketSize < 0 ||
			(obfs.MinPacketSize > 0 && obfs.MaxPacketSize > 0 && obfs.MinPacketSize > obfs.MaxPacketSize) {
			return common.NewError("gecko packet sizes must not be negative and minPacketSize must not exceed maxPacketSize (0 = the client's defaults)")
		}
		return checkTargets(engineSingbox)
	}
	network := streamNetworkOf(inbound)
	if !SidecarNetwork(network) {
		return nil
	}
	if !isSidecarProtocol(inbound.Protocol) {
		return common.NewError(fmt.Sprintf(
			"transport %q is served by the built-in sing-box engine, which only supports vless, vmess and trojan (got %q)",
			network, string(inbound.Protocol)))
	}
	var stream map[string]any
	_ = json.Unmarshal([]byte(inbound.StreamSettings), &stream)
	security, _ := stream["security"].(string)
	if network == "quic" && security != "tls" && security != "reality" {
		return common.NewError("QUIC transport requires TLS or REALITY security (QUIC is a TLS transport)")
	}
	if security == "reality" && inbound.Protocol == model.VMESS {
		return common.NewError("REALITY is not supported for VMess on the sing-box engine")
	}
	if security == "reality" && network == "http" {
		return common.NewError("REALITY is not supported with the HTTP transport on the sing-box engine")
	}
	return checkTargets(engineSingbox)
}

// --- rendering ---------------------------------------------------------------

type singboxRender struct {
	Config []byte
	// EmailInbound maps each served account email (account key) to its
	// inbound id when the account sits on exactly ONE sidecar inbound —
	// the stampSourceInbound semantics the traffic job uses elsewhere.
	EmailInbound map[string]int
	Tags         map[string]int // inbound tag -> inbound id
	Users        []string       // served account emails (stats users list)
	InboundTags  []string
}

// singboxClientEnabled is the depletion/manual-enable filter every
// sidecar user list applies: the entry's own flag AND the panel-wide
// account state must both say yes.
func singboxClientEnabled(c model.Client, enableByEmail map[string]bool) bool {
	if !c.Enable {
		return false
	}
	if en, ok := enableByEmail[accountKey(c.Email)]; ok && !en {
		return false
	}
	return true
}

// singboxUsers builds the sing-box user list for one inbound from its
// panel clients, applying the same depletion/manual-enable filter the
// Xray render applies.
func singboxUsers(inbound *model.Inbound, clients []model.Client, enableByEmail map[string]bool) []map[string]any {
	var users []map[string]any
	for _, c := range clients {
		if !singboxClientEnabled(c, enableByEmail) {
			continue
		}
		u := map[string]any{"name": c.Email}
		switch inbound.Protocol {
		case model.VLESS, model.VMESS:
			u["uuid"] = c.ID
			if inbound.Protocol == model.VMESS {
				u["alterId"] = 0
			}
		case model.Trojan:
			u["password"] = c.Password
		}
		users = append(users, u)
	}
	return users
}

// singboxCertSink decides where one inbound's TLS material lands in a
// render: the paths written into the config, and (for the node sink)
// the file contents that must travel with the config. The local sink
// references file-based certificates by their panel path and
// materialises inline PEM under the panel's bin/singbox-certs/; the
// node sink (fix section 3) ships BOTH kinds as document files under
// the same singbox-certs/<tag>.* names, relative to the node's bin/,
// because a panel path means nothing on the node.
type singboxCertSink interface {
	certPaths(inbound *model.Inbound, certFile, keyFile string, crtLines, keyLines []string) (string, string, error)
}

// localCertSink is the panel-server sink: today's behaviour, unchanged.
type localCertSink struct{}

func (localCertSink) certPaths(inbound *model.Inbound, certFile, keyFile string, crtLines, keyLines []string) (string, string, error) {
	if certFile != "" && keyFile != "" {
		return certFile, keyFile, nil
	}
	if len(crtLines) == 0 || len(keyLines) == 0 {
		return "", "", fmt.Errorf("inbound %s: certificate has neither file paths nor inline PEM", inbound.Tag)
	}
	dir := filepath.Join(config.GetBinFolderPath(), "singbox-certs")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", "", err
	}
	certPath := filepath.Join(dir, inbound.Tag+".crt")
	keyPath := filepath.Join(dir, inbound.Tag+".key")
	if err := os.WriteFile(certPath, []byte(strings.Join(crtLines, "\n")+"\n"), 0o644); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(keyPath, []byte(strings.Join(keyLines, "\n")+"\n"), 0o600); err != nil {
		return "", "", err
	}
	return certPath, keyPath, nil
}

// nodeCertSink collects the render's TLS material into Files (relative
// path -> PEM content) for the engines document, and returns the
// relative paths the node's sing-box resolves against its bin/.
type nodeCertSink struct {
	Files map[string]string
}

func (s *nodeCertSink) certPaths(inbound *model.Inbound, certFile, keyFile string, crtLines, keyLines []string) (string, string, error) {
	crtRel := "singbox-certs/" + inbound.Tag + ".crt"
	keyRel := "singbox-certs/" + inbound.Tag + ".key"
	if certFile != "" && keyFile != "" {
		crt, err := os.ReadFile(certFile)
		if err != nil {
			return "", "", fmt.Errorf("inbound %s: reading certificate file for node delivery: %w", inbound.Tag, err)
		}
		key, err := os.ReadFile(keyFile)
		if err != nil {
			return "", "", fmt.Errorf("inbound %s: reading key file for node delivery: %w", inbound.Tag, err)
		}
		s.Files[crtRel] = string(crt)
		s.Files[keyRel] = string(key)
		return crtRel, keyRel, nil
	}
	if len(crtLines) == 0 || len(keyLines) == 0 {
		return "", "", fmt.Errorf("inbound %s: certificate has neither file paths nor inline PEM", inbound.Tag)
	}
	s.Files[crtRel] = strings.Join(crtLines, "\n") + "\n"
	s.Files[keyRel] = strings.Join(keyLines, "\n") + "\n"
	return crtRel, keyRel, nil
}

// singboxTLS builds the sing-box TLS block for an inbound's stream, or nil
// for security "none". Where the certificate material lands is the
// sink's decision (see singboxCertSink). REALITY is translated when the
// stored shape maps onto sing-box's schema; anything else returns an
// error so the render (and `sing-box check` behind it) refuses rather
// than guesses.
func singboxTLS(inbound *model.Inbound, stream map[string]any, network string, sink singboxCertSink) (map[string]any, error) {
	security, _ := stream["security"].(string)
	switch security {
	case "", "none":
		return nil, nil
	case "tls":
		ts, _ := stream["tlsSettings"].(map[string]any)
		tls := map[string]any{"enabled": true}
		if sn, _ := ts["serverName"].(string); sn != "" {
			tls["server_name"] = sn
		}
		alpn := stringList(ts["alpn"])
		if len(alpn) == 0 {
			if network == "quic" || network == "hysteria" {
				alpn = []string{"h3"}
			} else {
				alpn = []string{"h2"}
			}
		}
		tls["alpn"] = alpn
		certs, _ := ts["certificates"].([]any)
		if len(certs) == 0 {
			return nil, fmt.Errorf("inbound %s: TLS security but no certificate configured", inbound.Tag)
		}
		cert, _ := certs[0].(map[string]any)
		certFile, _ := cert["certificateFile"].(string)
		keyFile, _ := cert["keyFile"].(string)
		crtLines := stringList(cert["certificate"])
		keyLines := stringList(cert["key"])
		certPath, keyPath, err := sink.certPaths(inbound, certFile, keyFile, crtLines, keyLines)
		if err != nil {
			return nil, err
		}
		tls["certificate_path"] = certPath
		tls["key_path"] = keyPath
		return tls, nil
	case "reality":
		rs, _ := stream["realitySettings"].(map[string]any)
		priv, _ := rs["privateKey"].(string)
		if priv == "" {
			return nil, fmt.Errorf("inbound %s: REALITY security but no privateKey", inbound.Tag)
		}
		tls := map[string]any{"enabled": true}
		names := stringList(rs["serverNames"])
		serverName := ""
		if len(names) > 0 {
			serverName = names[0]
		}
		if sn, _ := rs["serverName"].(string); sn != "" {
			serverName = sn
		}
		if serverName != "" {
			tls["server_name"] = serverName
		}
		target, _ := rs["target"].(string)
		host, portStr, err := net.SplitHostPort(target)
		if err != nil || host == "" {
			return nil, fmt.Errorf("inbound %s: REALITY target %q is not host:port, cannot map to sing-box handshake", inbound.Tag, target)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return nil, fmt.Errorf("inbound %s: REALITY target port %q is not numeric", inbound.Tag, portStr)
		}
		reality := map[string]any{
			"enabled":     true,
			"private_key": priv,
			"handshake":   map[string]any{"server": host, "server_port": port},
		}
		if sids := stringList(rs["shortIds"]); len(sids) > 0 {
			ids := make([]any, len(sids))
			for i, s := range sids {
				ids[i] = s
			}
			reality["short_id"] = ids
		}
		tls["reality"] = reality
		return tls, nil
	}
	return nil, fmt.Errorf("inbound %s: unsupported security %q for the sing-box engine", inbound.Tag, security)
}

func stringList(v any) []string {
	switch t := v.(type) {
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if s, ok := e.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return t
	case string:
		if t == "" {
			return nil
		}
		return []string{t}
	}
	return nil
}

// --- shadowtls / snell (native sidecar protocols) ---------------------------

// shadowtlsSettings is the panel-side settings shape of a shadowtls
// inbound: everything except the clients, which ride the standard
// clients[] entries (email identity, Password = the detour shadowsocks
// password, ShadowTlsPassword = the per-user shadowtls password).
type shadowtlsSettings struct {
	HandshakeServer   string `json:"handshakeServer"`
	HandshakePort     int    `json:"handshakePort"`
	HandshakePassword string `json:"handshakePassword"`
	Method            string `json:"method"`
	// DetourPassword is the detour inbound's SERVER password, read only
	// for 2022-blake3 methods (sing-box requires a server PSK there, the
	// per-user PSKs ride users[]); classic methods ignore it.
	DetourPassword string `json:"detourPassword"`
}

// renderShadowTLS builds the shadowtls inbound PLUS its detour
// shadowsocks inbound. Proven shape (panel server battery, sing-box
// v1.14.6 self-build): the detour SS inbound carries users[] with each
// client's own SS password, and the ST inbound carries users[] with
// each client's own ST password — the two passwords are independent,
// stats attribute to the ST user name (the email), and a plain SS
// client aimed at the ST port is rejected. The detour inbound binds
// loopback on an ephemeral port: sing-box still starts a listener for
// it, and it must never be reachable directly — traffic reaches it
// only through the ST detour.
func renderShadowTLS(inbound *model.Inbound, clients []model.Client, enableByEmail map[string]bool) (entries []any, emails []string, err error) {
	var st shadowtlsSettings
	if err := json.Unmarshal([]byte(inbound.Settings), &st); err != nil {
		return nil, nil, fmt.Errorf("inbound %s: bad shadowtls settings: %w", inbound.Tag, err)
	}
	var stUsers, ssUsers []any
	for _, c := range clients {
		if !singboxClientEnabled(c, enableByEmail) {
			continue
		}
		if c.Password == "" || c.ShadowTlsPassword == "" {
			continue // both credentials are required; a half-credentialed client cannot authenticate
		}
		stUsers = append(stUsers, map[string]any{"name": c.Email, "password": c.ShadowTlsPassword})
		ssUsers = append(ssUsers, map[string]any{"name": c.Email, "password": c.Password})
		emails = append(emails, c.Email)
	}
	if len(stUsers) == 0 {
		return nil, nil, nil
	}
	detourTag := inbound.Tag + "-ss"
	ss := map[string]any{
		"type": "shadowsocks", "tag": detourTag,
		"listen": "127.0.0.1", "listen_port": 0,
		"method": st.Method, "users": ssUsers,
	}
	if strings.HasPrefix(st.Method, "2022") {
		ss["password"] = st.DetourPassword
	}
	listen := inbound.Listen
	if listen == "" {
		listen = "::"
	}
	stIn := map[string]any{
		"type": "shadowtls", "tag": inbound.Tag,
		"listen": listen, "listen_port": inbound.Port,
		"version": 3, "password": st.HandshakePassword, "users": stUsers,
		"handshake": map[string]any{"server": st.HandshakeServer, "server_port": st.HandshakePort},
		"detour":    detourTag,
	}
	return []any{stIn, ss}, emails, nil
}

// snellSettings is the panel-side settings shape of a snell inbound.
type snellSettings struct {
	PSK      string `json:"psk"`
	ObfsMode string `json:"obfsMode"` // "off" | "http" | "tls" (panel spelling; sing-box says "none" for off)
}

// renderSnell builds the snell inbound. sing-box v1.14's snell server
// is version 5 (v4 clients with obfs, or v6): the inbound pins
// version 5 so the obfs choice exists; users[] carry each client's
// userkey on top of the shared PSK. A client presenting only the PSK
// (mihomo-style, no userkey) does NOT get through a users[] inbound —
// the multi-user service requires the userkey — so every served
// client must carry one; see the battery notes in singbox_test.go.
func renderSnell(inbound *model.Inbound, clients []model.Client, enableByEmail map[string]bool) (entries []any, emails []string, err error) {
	var sn snellSettings
	if err := json.Unmarshal([]byte(inbound.Settings), &sn); err != nil {
		return nil, nil, fmt.Errorf("inbound %s: bad snell settings: %w", inbound.Tag, err)
	}
	var users []any
	for _, c := range clients {
		if !singboxClientEnabled(c, enableByEmail) {
			continue
		}
		if c.SnellUserkey == "" {
			continue
		}
		users = append(users, map[string]any{"name": c.Email, "userkey": c.SnellUserkey})
		emails = append(emails, c.Email)
	}
	if len(users) == 0 {
		return nil, nil, nil
	}
	listen := inbound.Listen
	if listen == "" {
		listen = "::"
	}
	ib := map[string]any{
		"type": "snell", "tag": inbound.Tag,
		"listen": listen, "listen_port": inbound.Port,
		"version": 5, "psk": sn.PSK, "users": users,
	}
	if sn.ObfsMode == "http" || sn.ObfsMode == "tls" {
		ib["obfs_mode"] = sn.ObfsMode
	}
	return []any{ib}, emails, nil
}

// renderHysteria2Gecko builds the sing-box hysteria2 inbound for a Hy2
// inbound whose obfs is gecko (fix section 1). The shape mirrors what
// the bundled sing-box v1.14.6 accepts (proven with `sing-box check`
// and a live client): users carry each client's panel Auth as their
// hysteria2 password under their email name (so the v2ray_api counters
// attribute per account, like every other sidecar inbound), the obfs
// block is sing-box's flat spelling of the panel's finalmask mask, and
// the TLS block is the inbound's own tlsSettings translated by
// singboxTLS. Port hopping is NOT part of this render: the panel's
// nftables REDIRECT (web/service/hysteria_hop.go) is runtime-agnostic
// and covers the sidecar listener exactly like the core's.
func renderHysteria2Gecko(inbound *model.Inbound, clients []model.Client, enableByEmail map[string]bool, stream map[string]any, sink singboxCertSink) (entries []any, emails []string, err error) {
	obfs, ok := hysteriaObfsOf(inbound, "gecko")
	if !ok {
		return nil, nil, fmt.Errorf("inbound %s: no gecko obfs mask", inbound.Tag)
	}
	var users []any
	for _, c := range clients {
		if !singboxClientEnabled(c, enableByEmail) {
			continue
		}
		if c.Auth == "" {
			continue // no auth, no hysteria2 login: the account cannot authenticate
		}
		users = append(users, map[string]any{"name": c.Email, "password": c.Auth})
		emails = append(emails, c.Email)
	}
	if len(users) == 0 {
		return nil, nil, nil
	}
	tls, err := singboxTLS(inbound, stream, "hysteria", sink)
	if err != nil {
		return nil, nil, err
	}
	if tls == nil {
		return nil, nil, fmt.Errorf("inbound %s: hysteria2 requires TLS security", inbound.Tag)
	}
	ob := map[string]any{"type": "gecko", "password": obfs.Password}
	if obfs.MinPacketSize > 0 {
		ob["min_packet_size"] = obfs.MinPacketSize
	}
	if obfs.MaxPacketSize > 0 {
		ob["max_packet_size"] = obfs.MaxPacketSize
	}
	listen := inbound.Listen
	if listen == "" {
		listen = "::"
	}
	ib := map[string]any{
		"type": "hysteria2", "tag": inbound.Tag,
		"listen": listen, "listen_port": inbound.Port,
		"users": users, "obfs": ob, "tls": tls,
	}
	return []any{ib}, emails, nil
}

// singboxTransport builds the transport block for quic/http.
func singboxTransport(stream map[string]any, network string) map[string]any {
	switch network {
	case "quic":
		// Xray's quicSettings security/key/header have no sing-box
		// counterpart (sing-box QUIC is plain QUIC over the TLS block);
		// they are accepted by the form for shape compatibility and
		// intentionally not translated.
		return map[string]any{"type": "quic"}
	case "http":
		hs, _ := stream["httpSettings"].(map[string]any)
		tr := map[string]any{"type": "http"}
		if hosts := stringList(hs["host"]); len(hosts) > 0 {
			arr := make([]any, len(hosts))
			for i, h := range hosts {
				arr[i] = h
			}
			tr["host"] = arr
		}
		if p, _ := hs["path"].(string); p != "" {
			tr["path"] = p
		}
		if m, _ := hs["method"].(string); m != "" {
			tr["method"] = m
		}
		return tr
	}
	return nil
}

// RenderSingboxConfig renders the complete sing-box config for the given
// sidecar inbounds. Pure apart from inline-cert materialisation, so tests
// can drive it with fixtures.
func RenderSingboxConfig(inbounds []*model.Inbound, clientsByInbound map[int][]model.Client, enableByEmail map[string]bool) (*singboxRender, error) {
	return renderSingboxConfig(inbounds, clientsByInbound, enableByEmail, localCertSink{})
}

// renderSingboxConfig is RenderSingboxConfig with the certificate sink
// chosen by the caller: the local sink for this server's sidecar, the
// node sink (file-collecting) for a node's engines document.
func renderSingboxConfig(inbounds []*model.Inbound, clientsByInbound map[int][]model.Client, enableByEmail map[string]bool, sink singboxCertSink) (*singboxRender, error) {
	r := &singboxRender{EmailInbound: map[string]int{}, Tags: map[string]int{}}
	var sbInbounds []any
	emailCount := map[string]int{}
	for _, inbound := range inbounds {
		if inbound.Protocol == model.Mieru {
			continue // mieru is served by its own mita daemon, never the sidecar
		}
		if inbound.Protocol == model.TrustTunnel {
			continue // trusttunnel is served by its own endpoint daemon, never the sidecar
		}
		var stream map[string]any
		// Native sidecar protocols carry no streamSettings at all (the
		// form emits none), so an empty blob is a valid shape for them
		// and only for them.
		if strings.TrimSpace(inbound.StreamSettings) == "" && isNativeSidecarProtocol(inbound.Protocol) {
			stream = map[string]any{}
		} else if err := json.Unmarshal([]byte(inbound.StreamSettings), &stream); err != nil {
			return nil, fmt.Errorf("inbound %s: bad streamSettings: %w", inbound.Tag, err)
		}
		network := streamNetworkOf(inbound)
		if isNativeSidecarProtocol(inbound.Protocol) || isGeckoHysteria(inbound) {
			// shadowtls/snell: no stream, no TLS block — the builders
			// produce the whole inbound (two entries for shadowtls:
			// the ST inbound and its loopback detour). The detour tag
			// is deliberately NOT registered in Tags/InboundTags: its
			// counters would double-count the ST inbound's bytes, and
			// stats attribute to the ST/snell user names (emails).
			// Gecko Hy2 joins this branch with its stream parsed: its
			// builder produces the one hysteria2 entry.
			var entries []any
			var emails []string
			var err error
			switch {
			case inbound.Protocol == model.ShadowTLS:
				entries, emails, err = renderShadowTLS(inbound, clientsByInbound[inbound.Id], enableByEmail)
			case inbound.Protocol == model.Snell:
				entries, emails, err = renderSnell(inbound, clientsByInbound[inbound.Id], enableByEmail)
			default: // hysteria with gecko obfs
				entries, emails, err = renderHysteria2Gecko(inbound, clientsByInbound[inbound.Id], enableByEmail, stream, sink)
			}
			if err != nil {
				return nil, err
			}
			if len(entries) == 0 {
				continue
			}
			sbInbounds = append(sbInbounds, entries...)
			r.Tags[inbound.Tag] = inbound.Id
			r.InboundTags = append(r.InboundTags, inbound.Tag)
			for _, email := range emails {
				emailCount[email]++
				r.Users = append(r.Users, email)
			}
			continue
		}
		users := singboxUsers(inbound, clientsByInbound[inbound.Id], enableByEmail)
		if len(users) == 0 {
			continue
		}
		tls, err := singboxTLS(inbound, stream, network, sink)
		if err != nil {
			return nil, err
		}
		ib := map[string]any{
			"type":        strings.ToLower(string(inbound.Protocol)),
			"tag":         inbound.Tag,
			"listen":      inbound.Listen,
			"listen_port": inbound.Port,
			"users":       users,
			"transport":   singboxTransport(stream, network),
		}
		if ib["listen"] == "" {
			ib["listen"] = "::"
		}
		if tls != nil {
			ib["tls"] = tls
		}
		sbInbounds = append(sbInbounds, ib)
		r.Tags[inbound.Tag] = inbound.Id
		r.InboundTags = append(r.InboundTags, inbound.Tag)
		for _, u := range users {
			email := u["name"].(string)
			emailCount[email]++
			r.Users = append(r.Users, email)
		}
		// Second pass for the exactly-one stamp: done after counting.
		_ = users
	}
	// Exactly-one email -> inbound stamp.
	seen := map[string]int{}
	for _, inbound := range inbounds {
		for _, c := range clientsByInbound[inbound.Id] {
			if emailCount[c.Email] == 1 {
				seen[accountKey(c.Email)] = inbound.Id
			}
		}
	}
	r.EmailInbound = seen
	sort.Strings(r.Users)
	sort.Strings(r.InboundTags)
	cfg := map[string]any{
		"log": map[string]any{"level": "warn", "timestamp": true},
		"experimental": map[string]any{
			"clash_api": map[string]any{
				"external_controller": fmt.Sprintf("127.0.0.1:%d", SingboxClashPort),
			},
			"v2ray_api": map[string]any{
				"listen": fmt.Sprintf("127.0.0.1:%d", SingboxAPIPort),
				"stats": map[string]any{
					"enabled":   true,
					"inbounds":  r.InboundTags,
					"outbounds": []string{"direct"},
					"users":     r.Users,
				},
			},
		},
		"inbounds":  sbInbounds,
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route":     map[string]any{"final": "direct"},
	}
	data, err := json.MarshalIndent(cfg, "", " ")
	if err != nil {
		return nil, err
	}
	r.Config = data
	return r, nil
}

// --- lifecycle ---------------------------------------------------------------

// SingboxService owns the sidecar child process. The zero value is ready;
// the package-level instance below is the one the panel uses, mirroring
// how XrayService's process is a package-level singleton.
type SingboxService struct {
	inboundService InboundService
}

var (
	singboxMu      sync.Mutex
	singboxCmd     *exec.Cmd
	singboxHash    [32]byte
	singboxRender_ *singboxRender
)

// SingboxConfigPath is the sidecar config file, beside the Xray config.
func SingboxConfigPath() string {
	return filepath.Join(config.GetBinFolderPath(), "singbox.json")
}

// SingboxBinaryPath resolves the sidecar binary: the bundled extraction
// first, then PATH.
func SingboxBinaryPath() string {
	p := filepath.Join(config.GetBinFolderPath(), "sing-box-"+runtime.GOOS+"-"+runtime.GOARCH)
	if _, err := os.Stat(p); err == nil {
		return p
	}
	if lp, err := exec.LookPath("sing-box"); err == nil {
		return lp
	}
	return p
}

// IsSingboxRunning reports whether the sidecar child is alive.
func (s *SingboxService) IsSingboxRunning() bool {
	singboxMu.Lock()
	defer singboxMu.Unlock()
	return singboxCmd != nil && singboxCmd.Process != nil && singboxCmd.ProcessState == nil
}

// loadSidecarInbounds reads the current sidecar set from the DB.
func (s *SingboxService) loadSidecarInbounds() ([]*model.Inbound, map[int][]model.Client, map[string]bool, error) {
	all, err := s.inboundService.GetAllInbounds()
	if err != nil {
		return nil, nil, nil, err
	}
	targetsByInbound, terr := loadAllInboundTargets(database.GetDB())
	if terr != nil {
		return nil, nil, nil, terr
	}
	var set []*model.Inbound
	clientsBy := map[int][]model.Client{}
	for _, ib := range all {
		if !IsSidecarInbound(ib) {
			continue
		}
		if !targetsContain(targetsOfInbound(targetsByInbound, ib), 0) {
			continue // node-only sidecar-shaped rows are a save-time error; never render them anywhere
		}
		clients, err := s.inboundService.GetClients(ib)
		if err != nil {
			return nil, nil, nil, err
		}
		clientsBy[ib.Id] = clients
		set = append(set, ib)
	}
	enableByEmail, err := s.inboundService.EnableStateByEmail()
	if err != nil {
		return nil, nil, nil, err
	}
	return set, clientsBy, enableByEmail, nil
}

// SyncSingbox reconciles the running sidecar with the DB: render → check →
// SIGHUP/start/stop. A failed render or check leaves the running process
// and its config untouched. Safe to call on every traffic tick: unchanged
// renders are a hash compare and nothing else.
func (s *SingboxService) SyncSingbox() {
	set, clientsBy, enableByEmail, err := s.loadSidecarInbounds()
	if err != nil {
		logger.Warning("sing-box sidecar: load failed:", err)
		return
	}
	singboxMu.Lock()
	defer singboxMu.Unlock()
	if len(set) == 0 {
		if singboxCmd != nil {
			s.stopLocked()
		}
		return
	}
	render, err := RenderSingboxConfig(set, clientsBy, enableByEmail)
	if err != nil {
		logger.Warning("sing-box sidecar: render failed (keeping previous config):", err)
		return
	}
	if len(render.InboundTags) == 0 { // all inbounds lost their users
		if singboxCmd != nil {
			s.stopLocked()
		}
		return
	}
	hash := sha256.Sum256(render.Config)
	if singboxCmd != nil && singboxCmd.ProcessState == nil && hash == singboxHash {
		singboxRender_ = render
		return
	}
	// Validate BEFORE touching the live config/process.
	tmp := SingboxConfigPath() + ".tmp"
	if err := os.WriteFile(tmp, render.Config, 0o644); err != nil {
		logger.Warning("sing-box sidecar: write tmp config failed:", err)
		return
	}
	bin := SingboxBinaryPath()
	if out, err := exec.Command(bin, "check", "-c", tmp).CombinedOutput(); err != nil {
		logger.Warning("sing-box sidecar: config check failed (keeping previous config):", err, string(out))
		_ = os.Remove(tmp)
		return
	}
	if err := os.Rename(tmp, SingboxConfigPath()); err != nil {
		logger.Warning("sing-box sidecar: install config failed:", err)
		return
	}
	singboxHash = hash
	singboxRender_ = render
	if singboxCmd != nil && singboxCmd.Process != nil && singboxCmd.ProcessState == nil {
		// SIGHUP reloads the config in-process (proven with the stock
		// binary); no listener is dropped.
		if err := singboxCmd.Process.Signal(syscall.SIGHUP); err != nil {
			logger.Warning("sing-box sidecar: SIGHUP failed, restarting:", err)
			s.stopLocked()
			s.startLocked(bin)
		} else {
			logger.Info("sing-box sidecar: reloaded config via SIGHUP")
		}
		return
	}
	s.startLocked(bin)
}

func (s *SingboxService) startLocked(bin string) {
	cmd := exec.Command(bin, "run", "-c", SingboxConfigPath())
	cmd.Stdout = &singboxLogWriter{}
	cmd.Stderr = &singboxLogWriter{}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		logger.Warning("sing-box sidecar: start failed:", err)
		return
	}
	singboxCmd = cmd
	logger.Info("sing-box sidecar: started, pid", cmd.Process.Pid)
	go func() {
		_ = cmd.Wait()
		singboxMu.Lock()
		if singboxCmd == cmd {
			singboxCmd = nil
		}
		singboxMu.Unlock()
	}()
}

func (s *SingboxService) stopLocked() {
	if singboxCmd == nil || singboxCmd.Process == nil {
		singboxCmd = nil
		return
	}
	pid := singboxCmd.Process.Pid
	_ = syscall.Kill(-pid, syscall.SIGTERM)
	singboxCmd = nil
	singboxHash = [32]byte{}
	logger.Info("sing-box sidecar: stopped")
}

// StopSingbox stops the sidecar (panel shutdown / empty set).
func (s *SingboxService) StopSingbox() {
	singboxMu.Lock()
	defer singboxMu.Unlock()
	s.stopLocked()
}

// CurrentRender returns the last good render (stats stamping source).
func (s *SingboxService) CurrentRender() *singboxRender {
	singboxMu.Lock()
	defer singboxMu.Unlock()
	return singboxRender_
}

type singboxLogWriter struct{}

func (w *singboxLogWriter) Write(p []byte) (int, error) {
	for _, ln := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		if ln != "" {
			logger.Debug(singboxProcName + ": " + ln)
		}
	}
	return len(p), nil
}

// --- stats (v2ray_api StatsService) ------------------------------------------
//
// sing-box's v2ray_api speaks the V2RAY stats protocol
// (v2ray.core.app.stats.command.StatsService), whose service name and wire
// layout differ from Xray's (xray.app.stats.command), so the panel's Xray
// client cannot be reused. The messages are tiny, so they are encoded by
// hand below — the same technique xray/api.go uses for fork accounts.

// rawBytesCodec passes pre-encoded protobuf bytes through gRPC unchanged.
type rawBytesCodec struct{}

func (rawBytesCodec) Marshal(v any) ([]byte, error) {
	b, ok := v.([]byte)
	if !ok {
		return nil, fmt.Errorf("rawBytesCodec: unexpected type %T", v)
	}
	return b, nil
}
func (rawBytesCodec) Unmarshal(data []byte, v any) error {
	p, ok := v.(*[]byte)
	if !ok {
		return fmt.Errorf("rawBytesCodec: unexpected type %T", v)
	}
	*p = append((*p)[:0], data...)
	return nil
}
func (rawBytesCodec) Name() string { return "proto" }

func sbAppendVarint(buf []byte, v uint64) []byte {
	for v >= 0x80 {
		buf = append(buf, byte(v)|0x80)
		v >>= 7
	}
	return append(buf, byte(v))
}

func appendVarintField(buf []byte, num int, v uint64) []byte {
	buf = sbAppendVarint(buf, uint64(num)<<3|0)
	return sbAppendVarint(buf, v)
}
func appendBytesField(buf []byte, num int, b []byte) []byte {
	buf = sbAppendVarint(buf, uint64(num)<<3|2)
	buf = sbAppendVarint(buf, uint64(len(b)))
	return append(buf, b...)
}
func appendStringField(buf []byte, num int, s string) []byte {
	if s == "" {
		return buf
	}
	return appendBytesField(buf, num, []byte(s))
}

// encodeQueryStatsRequest builds a v2ray QueryStatsRequest:
// pattern=1 (deprecated, left empty), reset=2, patterns=3, regexp=4.
func encodeQueryStatsRequest(reset bool) []byte {
	var buf []byte
	if reset {
		buf = appendVarintField(buf, 2, 1)
	}
	buf = appendStringField(buf, 3, ">>>traffic>>>")
	buf = appendVarintField(buf, 4, 1) // regexp
	return buf
}

// parseSingboxStatsResponse decodes a QueryStatsResponse
// (repeated Stat stat = 1; Stat{name=1, value=2}) into name->value.
func parseSingboxStatsResponse(data []byte) (map[string]int64, error) {
	out := map[string]int64{}
	for len(data) > 0 {
		tag, n := consumeVarint(data)
		if n <= 0 {
			return nil, fmt.Errorf("bad varint")
		}
		data = data[n:]
		if tag>>3 != 1 || tag&7 != 2 {
			// Skip unknown fields by wire type.
			var err error
			data, err = skipField(data, int(tag&7))
			if err != nil {
				return nil, err
			}
			continue
		}
		l, n := consumeVarint(data)
		if n <= 0 || int(l) > len(data[n:]) {
			return nil, fmt.Errorf("bad stat length")
		}
		stat := data[n : n+int(l)]
		data = data[n+int(l):]
		name, value, err := parseSingboxStat(stat)
		if err != nil {
			return nil, err
		}
		out[name] = value
	}
	return out, nil
}

func parseSingboxStat(data []byte) (string, int64, error) {
	var name string
	var value int64
	for len(data) > 0 {
		tag, n := consumeVarint(data)
		if n <= 0 {
			return "", 0, fmt.Errorf("bad stat varint")
		}
		data = data[n:]
		switch {
		case tag>>3 == 1 && tag&7 == 2:
			l, m := consumeVarint(data)
			if m <= 0 || int(l) > len(data[m:]) {
				return "", 0, fmt.Errorf("bad stat name length")
			}
			name = string(data[m : m+int(l)])
			data = data[m+int(l):]
		case tag>>3 == 2 && tag&7 == 0:
			v, m := consumeVarint(data)
			if m <= 0 {
				return "", 0, fmt.Errorf("bad stat value")
			}
			value = int64(v)
			data = data[m:]
		default:
			var err error
			data, err = skipField(data, int(tag&7))
			if err != nil {
				return "", 0, err
			}
		}
	}
	return name, value, nil
}

func consumeVarint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < len(b) && i < 10; i++ {
		v |= uint64(b[i]&0x7f) << (7 * i)
		if b[i] < 0x80 {
			return v, i + 1
		}
	}
	return 0, -1
}

func skipField(data []byte, wire int) ([]byte, error) {
	switch wire {
	case 0:
		_, n := consumeVarint(data)
		if n <= 0 {
			return nil, fmt.Errorf("bad skip varint")
		}
		return data[n:], nil
	case 2:
		l, n := consumeVarint(data)
		if n <= 0 || int(l) > len(data[n:]) {
			return nil, fmt.Errorf("bad skip length")
		}
		return data[n+int(l):], nil
	case 5:
		if len(data) < 4 {
			return nil, fmt.Errorf("bad skip 32")
		}
		return data[4:], nil
	case 1:
		if len(data) < 8 {
			return nil, fmt.Errorf("bad skip 64")
		}
		return data[8:], nil
	}
	return nil, fmt.Errorf("unsupported wire type %d", wire)
}

// QuerySingboxStats queries the sidecar StatsService once. reset=true is
// query-and-reset, exactly the Xray discipline.
func QuerySingboxStats(ctx context.Context, reset bool) (map[string]int64, error) {
	addr := fmt.Sprintf("127.0.0.1:%d", SingboxAPIPort)
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var resp []byte
	err = conn.Invoke(ctx, "/v2ray.core.app.stats.command.StatsService/QueryStats",
		encodeQueryStatsRequest(reset), &resp, grpc.ForceCodec(rawBytesCodec{}))
	if err != nil {
		return nil, err
	}
	return parseSingboxStatsResponse(resp)
}

// FoldSingboxStats turns raw stat names into the panel's traffic records:
// user>>>email>>>traffic>>>uplink/downlink become ClientTraffic stamped
// with the source sidecar inbound (exactly-one map), and
// inbound>>>tag>>>traffic>>>* become inbound Traffic rows. Pure, so the
// fold is testable with a recorded fixture.
func FoldSingboxStats(stats map[string]int64, r *singboxRender) ([]*xray.Traffic, []*xray.ClientTraffic) {
	if r == nil {
		r = &singboxRender{EmailInbound: map[string]int{}, Tags: map[string]int{}}
	}
	clients := map[string]*xray.ClientTraffic{}
	byTag := map[string]*xray.Traffic{}
	for name, v := range stats {
		parts := strings.Split(name, ">>>")
		if len(parts) != 4 || parts[2] != "traffic" {
			continue
		}
		switch parts[0] {
		case "user":
			email := parts[1]
			ct, ok := clients[email]
			if !ok {
				ct = &xray.ClientTraffic{Email: email, InboundId: r.EmailInbound[accountKey(email)]}
				clients[email] = ct
			}
			if parts[3] == "downlink" {
				ct.Down = v
			} else {
				ct.Up = v
			}
		case "inbound":
			if _, ok := r.Tags[parts[1]]; !ok {
				continue
			}
			tr, ok2 := byTag[parts[1]]
			if !ok2 {
				tr = &xray.Traffic{IsInbound: true, Tag: parts[1]}
				byTag[parts[1]] = tr
			}
			if parts[3] == "downlink" {
				tr.Down = v
			} else {
				tr.Up = v
			}
		}
	}
	out := make([]*xray.ClientTraffic, 0, len(clients))
	for _, ct := range clients {
		out = append(out, ct)
	}
	inb := make([]*xray.Traffic, 0, len(byTag))
	for _, tr := range byTag {
		inb = append(inb, tr)
	}
	return inb, out
}

// CollectSingboxTraffic is the traffic job's sidecar poll: sync the
// sidecar with the DB, then query-and-reset its counters and fold them.
// Returns nil when the sidecar is not running (the common case: no
// sidecar inbounds).
func (s *SingboxService) CollectSingboxTraffic() ([]*xray.Traffic, []*xray.ClientTraffic) {
	s.SyncSingbox()
	if !s.IsSingboxRunning() {
		return nil, nil
	}
	stats, err := QuerySingboxStats(context.Background(), true)
	if err != nil {
		logger.Warning("sing-box sidecar: stats query failed:", err)
		return nil, nil
	}
	return FoldSingboxStats(stats, s.CurrentRender())
}
