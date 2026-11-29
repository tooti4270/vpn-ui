package service

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// REALITY target probe (inbound phase 1.7): the "Test target" button in
// the REALITY form asks the PANEL to probe the candidate target, because
// what matters is whether the target is a good REALITY front FROM THIS
// SERVER (reachable, a real TLS cert for the SNI, modern TLS), not from
// the operator's browser.
//
// Validation is deliberately proportionate: the caller already holds
// inbound-edit permission and could point a REALITY inbound at any
// host:port anyway, so this is not a new SSRF surface — but the input is
// still restricted to a well-formed host[:port] with no URL scheme, no
// path and a sane port, and the probe is a single TCP+TLS handshake with
// a hard 5s budget.

const realityProbeTimeout = 5 * time.Second

// RealityProbeResult is what the form renders after a probe.
type RealityProbeResult struct {
	Target      string `json:"target"`
	Reachable   bool   `json:"reachable"`
	TLSVersion  string `json:"tlsVersion,omitempty"`
	CertSubject string `json:"certSubject,omitempty"`
	CertIssuer  string `json:"certIssuer,omitempty"`
	CertExpiry  string `json:"certExpiry,omitempty"` // RFC3339
	CertValid   bool   `json:"certValid"`
	ALPN        string `json:"alpn,omitempty"`
	LatencyMs   int64  `json:"latencyMs"`
	Verdict     string `json:"verdict"`
	Error       string `json:"error,omitempty"`
}

// ParseRealityTarget validates and normalises a probe target to
// host and port (default 443). Exported for tests.
func ParseRealityTarget(raw string) (string, int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, errors.New("target is empty")
	}
	if strings.Contains(s, "://") || strings.ContainsAny(s, "/?#@ \t") {
		return "", 0, errors.New("target must be host[:port], not a URL")
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		// No port (or a bare IPv6 literal): treat the whole string as host.
		host = strings.Trim(s, "[]")
		portStr = "443"
		if strings.Contains(host, ":") && net.ParseIP(host) == nil {
			return "", 0, errors.New("target must be host[:port]")
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, errors.New("port must be between 1 and 65535")
	}
	if host == "" || strings.ContainsAny(host, " \t") {
		return "", 0, errors.New("host is empty or invalid")
	}
	if ip := net.ParseIP(host); ip == nil {
		// DNS name: labels of letters/digits/hyphen/dot only.
		for _, r := range host {
			ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
				(r >= '0' && r <= '9') || r == '-' || r == '.' || r == '_'
			if !ok {
				return "", 0, errors.New("host contains invalid characters")
			}
		}
	}
	return host, port, nil
}

// ProbeRealityTarget performs the TCP connect + TLS handshake (SNI =
// target host) and reports what the form needs. A failed probe is a
// RESULT (Reachable=false with a verdict), not an error; an error is
// returned only for a malformed target.
func ProbeRealityTarget(raw string) (*RealityProbeResult, error) {
	host, port, err := ParseRealityTarget(raw)
	if err != nil {
		return nil, err
	}
	res := &RealityProbeResult{Target: net.JoinHostPort(host, strconv.Itoa(port))}
	addr := net.JoinHostPort(host, strconv.Itoa(port))

	start := time.Now()
	dialer := &net.Dialer{Timeout: realityProbeTimeout}
	rawConn, err := dialer.Dial("tcp", addr)
	res.LatencyMs = time.Since(start).Milliseconds()
	if err != nil {
		res.Verdict = "Unreachable: TCP connect failed (" + err.Error() + ")"
		res.Error = err.Error()
		return res, nil
	}
	defer rawConn.Close()
	res.Reachable = true

	_ = rawConn.SetDeadline(time.Now().Add(realityProbeTimeout))
	// InsecureSkipVerify is deliberate: the probe must REPORT a bad cert,
	// not die on it. Validity is computed explicitly below from the
	// presented chain (expiry + x509 verification against system roots).
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, //nolint:gosec // reporting, verified manually below
		NextProtos:         []string{"h2", "http/1.1"},
	})
	hsStart := time.Now()
	if err := tlsConn.Handshake(); err != nil {
		res.Verdict = "Reachable over TCP, but the TLS handshake failed (" + err.Error() + ") — not usable as a REALITY target."
		res.Error = err.Error()
		return res, nil
	}
	res.LatencyMs = time.Since(start).Milliseconds()
	_ = hsStart
	state := tlsConn.ConnectionState()
	res.TLSVersion = tls.VersionName(state.Version)
	res.ALPN = state.NegotiatedProtocol
	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		res.CertSubject = leaf.Subject.String()
		res.CertIssuer = leaf.Issuer.String()
		res.CertExpiry = leaf.NotAfter.Format(time.RFC3339)
		opts := x509.VerifyOptions{DNSName: host, Intermediates: x509.NewCertPool()}
		for _, ic := range state.PeerCertificates[1:] {
			opts.Intermediates.AddCert(ic)
		}
		_, verr := leaf.Verify(opts)
		res.CertValid = verr == nil && time.Now().Before(leaf.NotAfter) && time.Now().After(leaf.NotBefore)
		if verr != nil {
			res.Error = "certificate verify: " + verr.Error()
		}
	}
	switch {
	case !res.CertValid:
		res.Verdict = fmt.Sprintf("Reachable, %s, but the certificate is not valid for %s — REALITY clients will reject it.", res.TLSVersion, host)
	case state.Version < tls.VersionTLS12:
		res.Verdict = fmt.Sprintf("Reachable with a valid certificate, but %s is old — prefer a TLS 1.2+ target.", res.TLSVersion)
	default:
		res.Verdict = fmt.Sprintf("Good REALITY target: reachable in %d ms, %s, valid certificate for %s.", res.LatencyMs, res.TLSVersion, host)
	}
	return res, nil
}
