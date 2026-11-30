package main

// store.go — everything about the agent's on-disk state: the home directory
// layout, node.json, the bearer token and the self-signed certificate.
//
// The agent deliberately has NO database and no state beyond these files
// (node-plan.md, Decision 1 / Part 2): node.json for its own settings, and
// bin/config.json — the last Xray config the panel pushed — so a node reboot
// re-applies it without waiting for the panel.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// defaultHome is where the install script puts the agent. A node server is a
// dedicated box for this one program, so a fixed /opt home (rather than the
// panel's "next to the binary" convention) keeps the systemd unit, the
// uninstall path and the operator's mental model all pointing at one place.
const defaultHome = "/opt/vpn-ui-node"

// defaultPort is the agent API port used when install is not told otherwise.
const defaultPort = 23889

// nodeConfig is the persisted node.json.
//
// TokenHash is the ONLY trace of the bearer token on disk: the lowercase hex
// SHA-256 of the token string. The plain token exists exactly twice in the
// world — in the panel's node record (where the operator pasted it) and in
// the install output the operator copied it from. Storing only the hash
// means anyone who reads this file (a leaked backup, a curious co-tenant)
// learns nothing they can authenticate with; a SHA-256 preimage is not
// recoverable, and the token itself is 256 bits of randomness, so there is
// nothing to brute-force either. Verification hashes the presented token and
// compares hashes (see auth.go), so the plain value is never needed here.
type nodeConfig struct {
	Port      int    `json:"port"`
	TokenHash string `json:"tokenHash"`
	CertFile  string `json:"certFile"`
	KeyFile   string `json:"keyFile"`
	// Host is the address printed in the install summary (what the operator
	// pastes into the panel). It is kept here so `token reset` can re-print
	// the full summary block without re-detecting (the detected address may
	// have changed, and the panel still has the ORIGINAL host — silently
	// printing a different one would invite a wrong edit).
	Host string `json:"host"`
}

// resolveHome applies the precedence --home flag > VPNUI_NODE_HOME > default.
func resolveHome(flagHome string) string {
	if flagHome != "" {
		return flagHome
	}
	if h := os.Getenv("VPNUI_NODE_HOME"); h != "" {
		return h
	}
	return defaultHome
}

// binDir is the agent's bin/ subdir: the Xray core binary and config.json.
func binDir(home string) string { return filepath.Join(home, "bin") }

// nodeJSONPath is the full path of node.json inside the home dir.
func nodeJSONPath(home string) string { return filepath.Join(home, "node.json") }

// prepareHome points the repo's xray package at the agent's bin dir.
//
// xray.GetBinaryPath()/GetConfigPath() resolve through
// config.GetBinFolderPath(), which reads the VPNUI_BIN_FOLDER env var. The
// panel sets that for its own layout; the agent must set it to <home>/bin
// BEFORE any xray path helper runs, or the core binary would be looked up as
// ./bin/xray-... relative to the working directory and the persisted config
// would land somewhere the next boot never reads. This is called at the top
// of every subcommand that touches xray paths, before anything else.
func prepareHome(home string) {
	os.Setenv("VPNUI_BIN_FOLDER", binDir(home))
}

// loadNodeConfig reads and parses node.json from the home dir.
func loadNodeConfig(home string) (*nodeConfig, error) {
	data, err := os.ReadFile(nodeJSONPath(home))
	if err != nil {
		return nil, err
	}
	var cfg nodeConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse node.json: %w", err)
	}
	if cfg.Port <= 0 {
		return nil, errors.New("node.json: port is missing or invalid")
	}
	if cfg.TokenHash == "" {
		return nil, errors.New("node.json: tokenHash is missing")
	}
	// Cert/key paths are stored absolute at install time, but tolerate a
	// relative value (a hand-moved home dir) by resolving it against home.
	if !filepath.IsAbs(cfg.CertFile) {
		cfg.CertFile = filepath.Join(home, cfg.CertFile)
	}
	if !filepath.IsAbs(cfg.KeyFile) {
		cfg.KeyFile = filepath.Join(home, cfg.KeyFile)
	}
	return &cfg, nil
}

// saveNodeConfig writes node.json atomically enough for a single-writer CLI
// (write + rename is overkill here; the file is tiny and only this binary
// writes it, always while the operator is standing in front of it).
func saveNodeConfig(home string, cfg *nodeConfig) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	// 0600: node.json carries no secret (only the token HASH), but it is the
	// agent's identity file; owner-only costs nothing.
	return os.WriteFile(nodeJSONPath(home), data, 0o600)
}

// hashToken returns the lowercase hex SHA-256 of a plain token string. This
// is the one representation of the token the agent ever stores or compares.
func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// generateToken mints a fresh bearer token: 32 random bytes, hex-encoded.
// Hex (rather than base64) because the operator copies this value by hand
// into the panel form, and hex has no characters a terminal, a chat app or a
// form field can mangle.
func generateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// generateCert creates the agent's self-signed certificate and private key.
//
// ECDSA P-256: small keys, fast handshakes, and every TLS stack the panel
// might use accepts it. The certificate is valid for 10 years and that is
// fine ON PURPOSE: the panel does not do CA validation at all — it pins this
// certificate's SHA-256 fingerprint (node-plan.md, Decision 4) — so expiry
// would only ever be a self-inflicted outage, never a security event. The
// SANs cover the install host (IP or DNS) plus loopback, so the cert is also
// well-formed for any client that does look at names.
func generateCert(host string) (certPEM, keyPEM []byte, fingerprint string, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "vpn-ui-node"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		// Self-signed: it IS its own CA, which keeps strict verifiers that
		// build a chain to the leaf itself happy.
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
	} else if host != "" {
		tmpl.DNSNames = append(tmpl.DNSNames, host)
	}
	// Loopback is always a SAN: the operator (and `status`-style tooling) may
	// legitimately talk to the agent via 127.0.0.1 even when the panel uses
	// the public host.
	tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP("127.0.0.1"))
	tmpl.DNSNames = append(tmpl.DNSNames, "localhost")

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, "", err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	// The fingerprint is what the panel pins: SHA-256 of the cert DER,
	// lowercase hex — the exact string printed in the install summary.
	sum := sha256.Sum256(der)
	return certPEM, keyPEM, hex.EncodeToString(sum[:]), nil
}

// certFingerprint reads a PEM certificate file and returns its SHA-256
// fingerprint (lowercase hex of the DER), the same value install printed.
func certFingerprint(certFile string) (string, error) {
	data, err := os.ReadFile(certFile)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return "", errors.New("no PEM block in certificate file")
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:]), nil
}

// detectHost returns the first non-loopback IPv4 address of this machine, or
// 127.0.0.1 when there is none. It is only a DEFAULT for the install summary
// (the operator can override with --host): the address printed is what goes
// into the panel's node record and the subscription links, so it must be the
// address the panel and clients can actually reach.
func detectHost() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "127.0.0.1"
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP.IsLoopback() {
			continue
		}
		if ip4 := ipNet.IP.To4(); ip4 != nil {
			return ip4.String()
		}
	}
	return "127.0.0.1"
}

// printSummary prints the ONE block the operator pastes into the panel's
// Add Node form. The plain token exists in the world only here (at install /
// token reset time) and in the panel — never in any file on this server.
func printSummary(host string, port int, token, fingerprint string) {
	fmt.Println("----- VPN-UI NODE -----")
	fmt.Printf("Host: %s\n", host)
	fmt.Printf("Port: %d\n", port)
	fmt.Printf("Token: %s\n", token)
	fmt.Printf("Cert-Fingerprint: %s\n", fingerprint)
	fmt.Println("-----------------------")
	fmt.Println("Paste these values into the panel's Add Node form.")
}
