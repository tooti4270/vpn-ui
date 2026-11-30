package service

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"gorm.io/gorm/clause"
)

// TrustTunnel (inbound phase 2.11) — a managed-daemon protocol family,
// the last of the phase-2.4 unoffered set to graduate.
//
// TrustTunnel's server is a whole separate daemon: the `trusttunnel_endpoint`
// binary (github.com/TrustTunnel/TrustTunnel, the AdGuard team's Rust
// endpoint, Apache-2.0, pinned v1.3.1 — build/trusttunnel/build.sh).
// Neither the Xray core nor the sing-box sidecar speaks the protocol
// (upstream sing-box has NO TrustTunnel outbound — an open feature
// request), so, like mieru's mita, the panel renders, supervises and
// accounts the daemon itself:
//
//   - one endpoint process per trusttunnel inbound, in its own working
//     directory under bin/trusttunnel/inbound-<id>/ holding the THREE
//     TOML files the endpoint takes (vpn.toml, hosts.toml,
//     credentials.toml) plus the TLS cert/key pair;
//   - config application is a full process restart per inbound whenever
//     the rendered files' hash changes (the mieru discipline: a failed
//     render leaves the running process and its on-disk config alone);
//   - enforcement is the render: only ENABLED, non-depleted clients are
//     written as credentials.toml users;
//   - accounting polls the endpoint's own metrics address (bound to
//     127.0.0.1 only, per_client_metrics on) at GET /clients and folds
//     DELTAS of its process-lifetime cumulative per-user counters
//     through the same AddTraffic path as every other family, with
//     baselines persisted in model.TrustTunnelTrafficState.
//
// Two upstream facts the render has to respect, both proven against the
// pinned binary in the phase-2.11 battery:
//
//   - vpn.toml MUST carry a [listen_protocols] section with the http1,
//     http2 and quic subsections present: the endpoint's HTTP/1 codec
//     unwraps listen_protocols.http1 and panics per request without it
//     (the metrics server rides that same codec), and the endpoint
//     refuses to start without the section at all.
//   - the direction labels are SWAPPED in v1.3.1. A controlled
//     download-only transfer of 300,000 bytes through the official
//     client moved the endpoint's "inbound" counter by ~306 KB and its
//     "outbound" counter by only the request bytes; a controlled
//     upload-only transfer of 200,000 bytes moved "outbound" by
//     ~201 KB. So the endpoint's `inbound` is bytes flowing INTO the
//     client (panel Down) and its `outbound` is bytes the client sent
//     (panel Up), the opposite of METRICS.md's prose. The parser below
//     folds with that empirical mapping; if a future pin fixes the
//     labels, the mapping flips with the pin and this comment is where
//     the re-verification starts.
//
// The TLS certificate is MANDATORY (hosts.toml names one) and the panel
// generates a self-signed one per inbound on first sync, persisted in
// the workdir and reused across restarts; it is regenerated only when
// the hostname changes. That is the test/local path: the generated cert
// is embedded in each client's tt:// link, so official clients trust it
// by pinning — but a production deployment still wants a real domain
// with a publicly trusted certificate in the workdir instead.

// TrustTunnelVersion is the pinned TrustTunnel release the bundled
// endpoint binary is built from (build/trusttunnel/build.sh records the
// same pin + tarball hashes).
const TrustTunnelVersion = "v1.3.1"

// trusttunnelSettings is the panel-side settings shape of a trusttunnel
// inbound: everything except the clients, which ride the standard
// clients[] entries (email identity, Password = the endpoint user
// password).
type trusttunnelSettings struct {
	// Hostname is the TLS SNI / certificate name clients use for the
	// endpoint. Empty means "the inbound's own address"; an IP literal
	// in either place resolves to localhost, because an IP can never
	// be a TLS SNI (see trustTunnelHostname).
	Hostname string `json:"hostname"`
}

// trustTunnelHostname resolves the effective TLS hostname of an inbound:
// the settings value when set, else the inbound's listen address when it
// is a specific one, else localhost (the self-signed test path).
//
// The result is the SNI clients present, the main_hosts key the endpoint
// matches that SNI against, and the certificate name — so it must be a
// DNS name, never an IP literal. rustls discards an IP presented as SNI
// ("ignoring IP address presented as hostname"), after which the
// endpoint sees no matching SNI and drops every connection: an inbound
// whose effective hostname is an IP is dead by construction. (Proven
// live 2026-11-30 against endpoint 1.3.1: with the node's IP as
// hostname the endpoint dropped openssl and ttclient alike; with a DNS
// hostname the same binary and credentials carried a full tunnel.) An
// IP result therefore falls back to localhost: the generated
// certificate always carries localhost as a DNS SAN, clients pin that
// certificate, and they still dial the IP from the link's address
// field, so the tunnel works end to end. An operator who configures a
// real DNS hostname is unaffected.
func trustTunnelHostname(inbound *model.Inbound) string {
	var st trusttunnelSettings
	if strings.TrimSpace(inbound.Settings) != "" {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal([]byte(inbound.Settings), &raw); err == nil {
			if b, ok := raw["hostname"]; ok {
				_ = json.Unmarshal(b, &st.Hostname)
			}
		}
	}
	h := strings.TrimSpace(st.Hostname)
	if h == "" {
		if l := strings.TrimSpace(inbound.Listen); l != "" && l != "0.0.0.0" && l != "::" {
			h = l
		}
	}
	if h == "" || net.ParseIP(h) != nil {
		return "localhost"
	}
	return h
}

// TrustTunnelHostname is trustTunnelHostname for the delivery layer
// (the Clash entry's sni field names the same host the certificate is
// minted for).
func TrustTunnelHostname(inbound *model.Inbound) string {
	return trustTunnelHostname(inbound)
}

// IsTrustTunnelInbound reports whether this inbound belongs to the
// trusttunnel daemon set: an ENABLED trusttunnel inbound (mirrors
// IsMieruInbound).
func IsTrustTunnelInbound(inbound *model.Inbound) bool {
	return inbound != nil && inbound.Enable && inbound.Protocol == model.TrustTunnel
}

// IsTrustTunnelShaped is IsTrustTunnelInbound without the enable check —
// the save/apply paths' view: a trusttunnel inbound must never reach
// the Xray API, enabled or not.
func IsTrustTunnelShaped(inbound *model.Inbound) bool {
	return inbound != nil && inbound.Protocol == model.TrustTunnel
}

// trusttunnelMetricsPort is the 127.0.0.1 metrics port of one inbound's
// endpoint. Derived from the inbound id so every daemon on the host has
// its own; the range stays clear of the panel's own ports and of the
// ephemeral band's usual start.
func trusttunnelMetricsPort(inboundId int) int {
	return 31000 + inboundId
}

// tomlQuote renders s as a TOML basic string. The endpoint's parser is a
// real TOML parser, so the render escapes rather than interpolating raw.
func tomlQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&b, `\u%04X`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// RenderTrustTunnelConfigs renders one inbound's three endpoint TOML
// files from the DB inbound + its ENABLED, non-depleted clients (the
// singboxClientEnabled filter). Clients without a password are omitted —
// the endpoint cannot authenticate them. Returns the files by name and
// the served user names (emails), sorted. Pure, so tests can drive it
// with fixtures; the workdir the files reference is derived from the
// inbound id exactly as the lifecycle writes it.
func RenderTrustTunnelConfigs(inbound *model.Inbound, clients []model.Client, enableByEmail map[string]bool) (map[string][]byte, []string, error) {
	return renderTrustTunnelConfigs(inbound, clients, enableByEmail, trusttunnelWorkDir(inbound.Id))
}

// renderTrustTunnelConfigs is RenderTrustTunnelConfigs with the
// directory the TOML files reference chosen by the caller. The local
// lifecycle passes the inbound's absolute workdir; a NODE render
// (fix section 3) passes "" so the files reference their own basenames
// (credentials.toml, cert.pem, key.pem) — the node's agent writes them
// into the daemon's workdir and starts the endpoint with that workdir
// as its cwd, so the basenames resolve to the same files.
func renderTrustTunnelConfigs(inbound *model.Inbound, clients []model.Client, enableByEmail map[string]bool, dir string) (map[string][]byte, []string, error) {
	type ttUser struct{ name, password string }
	var users []ttUser
	var names []string
	for _, c := range clients {
		if !singboxClientEnabled(c, enableByEmail) {
			continue
		}
		if c.Password == "" {
			continue
		}
		users = append(users, ttUser{c.Email, c.Password})
		names = append(names, c.Email)
	}
	if len(users) == 0 {
		return nil, nil, nil
	}
	sort.Slice(users, func(i, j int) bool { return users[i].name < users[j].name })
	sort.Strings(names)

	listen := strings.TrimSpace(inbound.Listen)
	if listen == "" {
		listen = "0.0.0.0"
	}

	// vpn.toml — [listen_protocols] with ALL THREE subsections is
	// mandatory in v1.3.1 (see the family comment above). The metrics
	// address is loopback-only: /clients exposes usernames and IPs.
	vpn := fmt.Sprintf(`listen_address = %s
ipv6_available = false
allow_private_network_connections = false
credentials_file = %s

[metrics]
address = %s
request_timeout_secs = 3
per_client_metrics = true

[listen_protocols.http1]
upload_buffer_size = 32768

[listen_protocols.http2]
initial_connection_window_size = 8388608
initial_stream_window_size = 131072
max_concurrent_streams = 1000
max_frame_size = 16384
header_table_size = 65536

[listen_protocols.quic]
recv_udp_payload_size = 1350
send_udp_payload_size = 1350
initial_max_data = 104857600
initial_max_stream_data_bidi_local = 1048576
initial_max_stream_data_bidi_remote = 1048576
initial_max_stream_data_uni = 1048576
initial_max_streams_bidi = 4096
initial_max_streams_uni = 4096
max_connection_window = 25165824
max_stream_window = 16777216
disable_active_migration = true
enable_early_data = true
message_queue_capacity = 4096
`, tomlQuote(fmt.Sprintf("%s:%d", listen, inbound.Port)),
		tomlQuote(filepath.Join(dir, "credentials.toml")),
		tomlQuote(fmt.Sprintf("127.0.0.1:%d", trusttunnelMetricsPort(inbound.Id))))

	hosts := fmt.Sprintf(`[[main_hosts]]
hostname = %s
cert_chain_path = %s
private_key_path = %s
`, tomlQuote(trustTunnelHostname(inbound)),
		tomlQuote(filepath.Join(dir, "cert.pem")),
		tomlQuote(filepath.Join(dir, "key.pem")))

	var cred strings.Builder
	for _, u := range users {
		fmt.Fprintf(&cred, "[[client]]\nusername = %s\npassword = %s\n\n", tomlQuote(u.name), tomlQuote(u.password))
	}

	files := map[string][]byte{
		"vpn.toml":         []byte(vpn),
		"hosts.toml":       []byte(hosts),
		"credentials.toml": []byte(cred.String()),
	}
	return files, names, nil
}

// --- certificate -------------------------------------------------------------

// generateTrustTunnelCert mints a self-signed cert+key for hostname.
// The SAN set carries the hostname (as DNS name, or as an IP when the
// hostname IS one) plus loopback, so the test/local path verifies
// against the same cert the links pin. Ten-year validity: the cert is a
// pinned trust anchor here, not a web PKI identity.
func generateTrustTunnelCert(hostname string) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: hostname},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	if ip := net.ParseIP(hostname); ip != nil {
		tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
	} else {
		tmpl.DNSNames = append(tmpl.DNSNames, hostname)
	}
	if hostname != "localhost" {
		tmpl.DNSNames = append(tmpl.DNSNames, "localhost")
	}
	tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP("127.0.0.1"), net.ParseIP("::1"))
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

// loadOrCreateTrustTunnelCert returns the inbound's persisted cert+key
// PEM for hostname, generating and persisting the pair on first use or
// when the hostname changed since the persisted pair was minted. The
// hostname the pair was minted for is kept in hostname.txt beside it, so
// a rename is the only regeneration trigger.
func loadOrCreateTrustTunnelCert(dir, hostname string) (certPEM, keyPEM []byte, err error) {
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	hostPath := filepath.Join(dir, "hostname.txt")
	if prev, rerr := os.ReadFile(hostPath); rerr == nil && strings.TrimSpace(string(prev)) == hostname {
		if c, rerr := os.ReadFile(certPath); rerr == nil {
			if k, rerr := os.ReadFile(keyPath); rerr == nil {
				if _, perr := x509.ParseCertificate(mustDecodePEM(c)); perr == nil {
					return c, k, nil
				}
			}
		}
	}
	certPEM, keyPEM, err = generateTrustTunnelCert(hostname)
	if err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(hostPath, []byte(hostname+"\n"), 0o644); err != nil {
		return nil, nil, err
	}
	return certPEM, keyPEM, nil
}

func mustDecodePEM(pemBytes []byte) []byte {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil
	}
	return block.Bytes
}

// EnsureTrustTunnelCert returns the DER bytes of the inbound's endpoint
// certificate, materialising the persisted pair first when needed. The
// sub's link builder pins exactly these bytes in every tt:// link, so
// the cert a client trusts is the cert the daemon serves.
func EnsureTrustTunnelCert(inbound *model.Inbound) ([]byte, error) {
	certPEM, _, err := loadOrCreateTrustTunnelCert(trusttunnelWorkDir(inbound.Id), trustTunnelHostname(inbound))
	if err != nil {
		return nil, err
	}
	der := mustDecodePEM(certPEM)
	if der == nil {
		return nil, fmt.Errorf("trusttunnel inbound %d: persisted cert is not PEM", inbound.Id)
	}
	return der, nil
}

// --- deep link ---------------------------------------------------------------

// ttVarint encodes v as a QUIC variable-length integer (RFC 9000 §16),
// the framing the tt:// deep-link TLV stream uses.
func ttVarint(v uint64) []byte {
	switch {
	case v < 0x40:
		return []byte{byte(v)}
	case v < 0x4000:
		return []byte{byte(v>>8) | 0x40, byte(v)}
	case v < 0x40000000:
		return []byte{byte(v>>24) | 0x80, byte(v >> 16), byte(v >> 8), byte(v)}
	default:
		return []byte{byte(v>>56) | 0xc0, byte(v >> 48), byte(v >> 40), byte(v >> 32),
			byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
	}
}

func ttTLV(tag uint64, value []byte) []byte {
	out := ttVarint(tag)
	out = append(out, ttVarint(uint64(len(value)))...)
	return append(out, value...)
}

// BuildTrustTunnelLink constructs the per-client tt:// deep link from
// the connection fields, byte-for-byte the way the endpoint's own
// export (`trusttunnel_endpoint -c <user> -f deeplink`) builds it: a
// base64url (unpadded) QUIC-varint TLV stream — version tag 0x00 =
// format 2, then hostname (0x01), username (0x05), password (0x06), the
// address (0x02, host:port) and the endpoint certificate as raw DER
// (0x08). Fields at their defaults (empty custom SNI, has_ipv6, http2
// upstream) are omitted, exactly as the endpoint omits them. The format
// is pinned against the pinned binary's own export by
// TestTrustTunnelLinkMatchesEndpointExport in trusttunnel_test.go,
// whose fixture link was produced by upstream's reference encoder for
// the same fields.
func BuildTrustTunnelLink(hostname, address string, username, password string, certDER []byte) string {
	return buildTrustTunnelLink(hostname, address, username, password, "", certDER)
}

// buildTrustTunnelLink is BuildTrustTunnelLink with the optional
// display name (tag 0x0C, the endpoint export's -n flag): the field the
// sub's remark rides in, since a tt:// link has no fragment to carry it.
func buildTrustTunnelLink(hostname, address string, username, password, name string, certDER []byte) string {
	var buf []byte
	buf = append(buf, ttTLV(0x00, ttVarint(2))...)
	buf = append(buf, ttTLV(0x01, []byte(hostname))...)
	buf = append(buf, ttTLV(0x05, []byte(username))...)
	buf = append(buf, ttTLV(0x06, []byte(password))...)
	buf = append(buf, ttTLV(0x02, []byte(address))...)
	if len(certDER) > 0 {
		buf = append(buf, ttTLV(0x08, certDER)...)
	}
	if name != "" {
		buf = append(buf, ttTLV(0x0c, []byte(name))...)
	}
	return "tt://?" + base64.RawURLEncoding.EncodeToString(buf)
}

// TrustTunnelClientLink assembles one client's tt:// link for an
// inbound: the effective hostname, the inbound's persisted certificate
// (materialised on first use, so the pinned cert IS the served cert)
// and the dest:port the client should dial.
func TrustTunnelClientLink(inbound *model.Inbound, dest string, port int, email, password, remark string) (string, error) {
	der, err := EnsureTrustTunnelCert(inbound)
	if err != nil {
		return "", err
	}
	return buildTrustTunnelLink(trustTunnelHostname(inbound), net.JoinHostPort(dest, fmt.Sprint(port)), email, password, remark, der), nil
}

// --- lifecycle ---------------------------------------------------------------

// TrustTunnelService owns the per-inbound endpoint child processes. The
// zero value is ready; the traffic job holds one, mirroring MieruService.
type TrustTunnelService struct {
	inboundService InboundService
}

type trusttunnelProc struct {
	cmd  *exec.Cmd
	hash [32]byte
}

var (
	trusttunnelMu    sync.Mutex
	trusttunnelProcs = map[int]*trusttunnelProc{}
)

// TrustTunnelBinaryPath resolves the endpoint binary: the bundled
// extraction first, then PATH (mirrors MieruBinaryPath). The bundled
// path is absolute (see absBinPath in mieru.go): startLocked runs it
// with cmd.Dir set to the work dir, where a relative path would
// resolve against the work dir and never be found.
func TrustTunnelBinaryPath() string {
	p := absBinPath("trusttunnel-endpoint-" + runtime.GOOS + "-" + runtime.GOARCH)
	if _, err := os.Stat(p); err == nil {
		return p
	}
	if lp, err := exec.LookPath("trusttunnel_endpoint"); err == nil {
		return lp
	}
	return p
}

// trusttunnelWorkDir is one inbound's daemon home: the three TOML files
// plus cert.pem/key.pem. Absolute (see absBinPath in mieru.go): it is
// the endpoint's cmd.Dir, the parent of the TOML paths passed as its
// arguments, and the parent of the credentials/cert paths written
// INSIDE vpn.toml/hosts.toml — all resolved by the daemon against its
// own cwd, so a relative work dir pointed every one of them at a
// non-existent nested path.
func trusttunnelWorkDir(inboundId int) string {
	return absBinPath("trusttunnel", fmt.Sprintf("inbound-%d", inboundId))
}

// loadTrustTunnelInbounds reads the current trusttunnel set from the DB
// (enabled, local-target inbounds only — save validation keeps
// trusttunnel local-only).
func (s *TrustTunnelService) loadTrustTunnelInbounds() ([]*model.Inbound, map[int][]model.Client, map[string]bool, error) {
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
		if !IsTrustTunnelInbound(ib) {
			continue
		}
		if !targetsContain(targetsOfInbound(targetsByInbound, ib), 0) {
			continue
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

// SyncTrustTunnel reconciles the running endpoint processes with the
// DB: one process per trusttunnel inbound, restarted whenever its
// rendered config (files + cert) changes. A failed render leaves that
// inbound's running process and its on-disk config untouched. Safe to
// call on every traffic tick: unchanged renders are a hash compare and
// nothing else.
func (s *TrustTunnelService) SyncTrustTunnel() {
	set, clientsBy, enableByEmail, err := s.loadTrustTunnelInbounds()
	if err != nil {
		logger.Warning("trusttunnel daemon: load failed:", err)
		return
	}
	trusttunnelMu.Lock()
	defer trusttunnelMu.Unlock()
	alive := map[int]bool{}
	for _, ib := range set {
		alive[ib.Id] = true
		files, _, err := RenderTrustTunnelConfigs(ib, clientsBy[ib.Id], enableByEmail)
		if err != nil {
			logger.Warning("trusttunnel daemon: render failed (keeping previous config):", err)
			continue
		}
		if len(files) == 0 { // no servable users left
			s.stopLocked(ib.Id)
			continue
		}
		dir := trusttunnelWorkDir(ib.Id)
		certPEM, _, err := loadOrCreateTrustTunnelCert(dir, trustTunnelHostname(ib))
		if err != nil {
			logger.Warning("trusttunnel daemon: cert failed (keeping previous config):", err)
			continue
		}
		// Validate BEFORE touching the live config/process: the renders
		// must carry the mandatory pieces (listen_protocols in vpn.toml,
		// a host entry, at least one credential).
		if err := checkTrustTunnelConfigs(files); err != nil {
			logger.Warning("trusttunnel daemon: config check failed (keeping previous config):", err)
			continue
		}
		hash := trusttunnelConfigHash(files, certPEM)
		if p, ok := trusttunnelProcs[ib.Id]; ok && p.cmd.ProcessState == nil && p.hash == hash {
			continue
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			logger.Warning("trusttunnel daemon: workdir failed:", err)
			continue
		}
		failed := false
		for name, data := range files {
			if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
				logger.Warning("trusttunnel daemon: write config failed:", err)
				failed = true
				break
			}
		}
		if failed {
			continue
		}
		s.stopLocked(ib.Id)
		s.startLocked(ib.Id, hash)
	}
	for id := range trusttunnelProcs {
		if !alive[id] {
			s.stopLocked(id)
		}
	}
}

// trusttunnelConfigHash folds the three rendered files and the cert PEM
// into the restart key: a hostname change mints a new cert, and the new
// cert alone must restart the daemon even if hosts.toml were unchanged
// (it never is — the hostname is in it — but the cert is an input the
// process actually reads, so it belongs in the hash).
func trusttunnelConfigHash(files map[string][]byte, certPEM []byte) [32]byte {
	h := sha256.New()
	for _, name := range []string{"vpn.toml", "hosts.toml", "credentials.toml"} {
		h.Write([]byte(name))
		h.Write(files[name])
	}
	h.Write(certPEM)
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

// checkTrustTunnelConfigs is the pre-flight the restart path runs so a
// bad render never replaces a working config: vpn.toml must carry the
// mandatory [listen_protocols] section, hosts.toml a host entry and
// credentials.toml at least one user.
func checkTrustTunnelConfigs(files map[string][]byte) error {
	vpn := string(files["vpn.toml"])
	if !strings.Contains(vpn, "[listen_protocols.http1]") ||
		!strings.Contains(vpn, "[listen_protocols.http2]") ||
		!strings.Contains(vpn, "[listen_protocols.quic]") {
		return fmt.Errorf("trusttunnel vpn.toml is missing a [listen_protocols] subsection")
	}
	if !strings.Contains(string(files["hosts.toml"]), "[[main_hosts]]") {
		return fmt.Errorf("trusttunnel hosts.toml has no [[main_hosts]] entry")
	}
	if !strings.Contains(string(files["credentials.toml"]), "[[client]]") {
		return fmt.Errorf("trusttunnel credentials.toml has no users")
	}
	return nil
}

func (s *TrustTunnelService) startLocked(inboundId int, hash [32]byte) {
	bin := TrustTunnelBinaryPath()
	dir := trusttunnelWorkDir(inboundId)
	cmd := exec.Command(bin, filepath.Join(dir, "vpn.toml"), filepath.Join(dir, "hosts.toml"))
	cmd.Dir = dir
	cmd.Stdout = &trusttunnelLogWriter{}
	cmd.Stderr = &trusttunnelLogWriter{}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		logger.Warning("trusttunnel daemon: start failed:", err)
		return
	}
	trusttunnelProcs[inboundId] = &trusttunnelProc{cmd: cmd, hash: hash}
	logger.Info("trusttunnel daemon: started for inbound", inboundId, ", pid", cmd.Process.Pid)
	go func() {
		_ = cmd.Wait()
		trusttunnelMu.Lock()
		if p, ok := trusttunnelProcs[inboundId]; ok && p.cmd == cmd {
			delete(trusttunnelProcs, inboundId)
		}
		trusttunnelMu.Unlock()
	}()
}

func (s *TrustTunnelService) stopLocked(inboundId int) {
	p, ok := trusttunnelProcs[inboundId]
	if !ok {
		return
	}
	delete(trusttunnelProcs, inboundId)
	if p.cmd.Process != nil && p.cmd.ProcessState == nil {
		_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGTERM)
	}
	logger.Info("trusttunnel daemon: stopped for inbound", inboundId)
}

// IsTrustTunnelRunning reports whether the inbound's endpoint child is alive.
func (s *TrustTunnelService) IsTrustTunnelRunning(inboundId int) bool {
	trusttunnelMu.Lock()
	defer trusttunnelMu.Unlock()
	p, ok := trusttunnelProcs[inboundId]
	return ok && p.cmd.Process != nil && p.cmd.ProcessState == nil
}

// StopTrustTunnel stops every endpoint child (panel shutdown).
func (s *TrustTunnelService) StopTrustTunnel() {
	trusttunnelMu.Lock()
	defer trusttunnelMu.Unlock()
	for id := range trusttunnelProcs {
		s.stopLocked(id)
	}
}

// --- IP limit: NOT enforced for TrustTunnel (fix section 2) ---------------
//
// The endpoint's GET /clients view was probed live (v1.3.1, 2026-11-28)
// with one account holding two simultaneous sessions from two different
// source addresses. The response was:
//
//	[{"username":"<the account>","ip":null,"sessions":0,
//	  "inbound":<bytes flowing>,"outbound":<bytes>},
//	 {"username":"","ip":"127.0.0.1","sessions":2,"inbound":0,"outbound":0}]
//
// The byte counters attach to the account's row, but that row never
// carries the live address or session count; the address/session half
// appears only on an anonymous row with an empty username. The two
// halves are never joined, so the panel cannot attribute live source
// addresses to accounts — and the endpoint offers no per-session
// disconnect in any case. The IP limit is therefore NOT enforced for
// TrustTunnel inbounds (the form says so); the speed limit IS, via the
// tc aggregate in sidecar_shape.go. If a future endpoint version joins
// username+ip+sessions in one row, enforcement can be revisited.

type trusttunnelLogWriter struct{}

func (w *trusttunnelLogWriter) Write(p []byte) (int, error) {
	for _, ln := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		if ln != "" {
			logger.Debug("trusttunnel_endpoint: " + ln)
		}
	}
	return len(p), nil
}

// --- accounting --------------------------------------------------------------

// trusttunnelUserCounters is one user's cumulative endpoint counters,
// already folded into panel direction (Up/Down) by the parser.
type trusttunnelUserCounters struct {
	Up   int64
	Down int64
}

// trusttunnelClientRow is one row of the endpoint's GET /clients view:
// the account, the source address of its session(s), its live session
// count and its process-lifetime cumulative counters (already folded
// into panel direction by the parser). Rows are the raw material of
// BOTH the accounting fold and the IP-limit worker (fix section 2):
// this view is the one surface that attributes a daemon session to an
// account AND an address at once.
type trusttunnelClientRow struct {
	Username string
	IP       string
	Sessions int
	Up       int64
	Down     int64
}

// parseTrustTunnelClientRows decodes the endpoint's GET /clients JSON:
// an array of {"username","ip","sessions","inbound","outbound"}.
// DIRECTION: v1.3.1's labels are empirically SWAPPED (see the family
// comment) — the endpoint's "inbound" is the client's download and its
// "outbound" is the client's upload, so the fold below maps
// inbound→Down and outbound→Up. The ip field is null for an account
// with no live session.
func parseTrustTunnelClientRows(out []byte) ([]trusttunnelClientRow, error) {
	var doc []struct {
		Username string  `json:"username"`
		IP       *string `json:"ip"`
		Sessions int     `json:"sessions"`
		Inbound  int64   `json:"inbound"`
		Outbound int64   `json:"outbound"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, err
	}
	rows := make([]trusttunnelClientRow, 0, len(doc))
	for _, u := range doc {
		if u.Username == "" {
			continue // unauthenticated sessions surface with an empty name
		}
		row := trusttunnelClientRow{
			Username: u.Username, Sessions: u.Sessions,
			Up: u.Outbound, Down: u.Inbound,
		}
		if u.IP != nil {
			row.IP = *u.IP
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// parseTrustTunnelClients folds the /clients rows into per-account
// cumulative counters for the accounting path.
func parseTrustTunnelClients(out []byte) (map[string]trusttunnelUserCounters, error) {
	rows, err := parseTrustTunnelClientRows(out)
	if err != nil {
		return nil, err
	}
	res := make(map[string]trusttunnelUserCounters, len(rows))
	for _, r := range rows {
		c := res[r.Username]
		c.Up += r.Up
		c.Down += r.Down
		res[r.Username] = c
	}
	return res, nil
}

// trusttunnelRowsRunner fetches one inbound's /clients rows; a variable
// so tests can substitute a recorded response for the real endpoint.
var trusttunnelRowsRunner = func(inboundId int) ([]trusttunnelClientRow, error) {
	url := fmt.Sprintf("http://127.0.0.1:%d/clients", trusttunnelMetricsPort(inboundId))
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("trusttunnel /clients: %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(bytes.TrimSpace(body), []byte("[")) {
		return nil, fmt.Errorf("trusttunnel /clients: unexpected body")
	}
	return parseTrustTunnelClientRows(body)
}

// trusttunnelMetricsRunner fetches one inbound's per-user counters; a
// variable so tests can substitute a recorded response for the real
// endpoint. Derived from the rows runner: one fetch serves accounting
// and the IP-limit worker alike.
var trusttunnelMetricsRunner = func(inboundId int) (map[string]trusttunnelUserCounters, error) {
	rows, err := trusttunnelRowsRunner(inboundId)
	if err != nil {
		return nil, err
	}
	res := make(map[string]trusttunnelUserCounters, len(rows))
	for _, r := range rows {
		c := res[r.Username]
		c.Up += r.Up
		c.Down += r.Down
		res[r.Username] = c
	}
	return res, nil
}

// foldTrustTunnelDeltas is foldMieruDeltas' twin: cumulative counters
// into per-user traffic records stamped with the source inbound, given
// the persisted baselines. A counter that went BACKWARDS (the endpoint
// restarted, so its process-lifetime counters reset) folds as the new
// value. Unknown users are neither billed nor baselined; a user seen
// for the first time folds its full cumulative value (its daemon is
// panel-managed from birth, so the history IS new).
func foldTrustTunnelDeltas(inboundId int, current map[string]trusttunnelUserCounters, prev map[string]trusttunnelUserCounters, known map[string]bool) ([]*xray.ClientTraffic, map[string]trusttunnelUserCounters) {
	newState := make(map[string]trusttunnelUserCounters, len(current))
	var records []*xray.ClientTraffic
	names := make([]string, 0, len(current))
	for name := range current {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !known[name] {
			continue
		}
		cur := current[name]
		newState[name] = cur
		var du, dd int64
		if p, seen := prev[name]; seen {
			du, dd = cur.Up-p.Up, cur.Down-p.Down
			if du < 0 {
				du = cur.Up
			}
			if dd < 0 {
				dd = cur.Down
			}
		} else {
			du, dd = cur.Up, cur.Down
		}
		if du == 0 && dd == 0 {
			continue
		}
		records = append(records, &xray.ClientTraffic{Email: name, InboundId: inboundId, Up: du, Down: dd})
	}
	return records, newState
}

// CollectTrustTunnelTraffic is the traffic job's trusttunnel poll: sync
// the daemons with the DB, then read each running daemon's cumulative
// counters and fold the deltas. Baselines persist in
// model.TrustTunnelTrafficState, so a panel restart neither
// double-counts nor loses bytes. Returns nil when no trusttunnel daemon
// is running (the common case).
func (s *TrustTunnelService) CollectTrustTunnelTraffic() []*xray.ClientTraffic {
	s.SyncTrustTunnel()
	set, clientsBy, _, err := s.loadTrustTunnelInbounds()
	if err != nil {
		logger.Warning("trusttunnel daemon: traffic load failed:", err)
		return nil
	}
	db := database.GetDB()
	var out []*xray.ClientTraffic
	for _, ib := range set {
		if !s.IsTrustTunnelRunning(ib.Id) {
			continue
		}
		current, err := trusttunnelMetricsRunner(ib.Id)
		if err != nil {
			logger.Warning("trusttunnel daemon: metrics failed for inbound", ib.Id, ":", err)
			continue
		}
		known := map[string]bool{}
		for _, c := range clientsBy[ib.Id] {
			known[c.Email] = true
		}
		prev := map[string]trusttunnelUserCounters{}
		if db != nil {
			var rows []model.TrustTunnelTrafficState
			if err := db.Where("node_id = ? AND inbound_id = ?", 0, ib.Id).Find(&rows).Error; err == nil {
				for _, r := range rows {
					prev[r.Email] = trusttunnelUserCounters{Up: r.Up, Down: r.Down}
				}
			}
		}
		records, newState := foldTrustTunnelDeltas(ib.Id, current, prev, known)
		if db != nil {
			for email, st := range newState {
				row := model.TrustTunnelTrafficState{NodeId: 0, InboundId: ib.Id, Email: email, Up: st.Up, Down: st.Down}
				if err := db.Clauses(clause.OnConflict{
					Columns:   []clause.Column{{Name: "node_id"}, {Name: "inbound_id"}, {Name: "email"}},
					DoUpdates: clause.AssignmentColumns([]string{"up", "down"}),
				}).Create(&row).Error; err != nil {
					logger.Warning("trusttunnel daemon: persist traffic state failed:", err)
				}
			}
		}
		out = append(out, records...)
	}
	return out
}
