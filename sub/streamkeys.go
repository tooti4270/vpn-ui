package sub

import (
	"bytes"
	"crypto/ecdh"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"strings"
)

// Key material and certificate facts the subscription generators need
// but the stored stream settings do not carry in client shape.
//
// Two stored-shape facts drive everything here:
//
//   - A REALITY inbound stores only the server-side privateKey. The
//     client-side publicKey/fingerprint pair lives under
//     realitySettings.settings ONLY when the inbound was built by a
//     client that writes it (the browser form does not, and neither
//     does the API), so generators that read nothing else handed out
//     REALITY links with no pbk at all — a link no client can build a
//     config from. The public key is a pure function of the private
//     key, so it is derived here instead of being required in storage.
//
//   - A TLS inbound whose certificate is the panel-generated
//     self-signed one (CN=localhost, issued by itself) can never pass
//     verification in a stock client. Whether that is true is a fact
//     about the certificate itself, so it is read off the certificate
//     (issuer == subject AND the signature verifies under the cert's
//     own key), never off a protocol list or a settings flag: an
//     inbound carrying a genuine, CA-issued certificate must NOT grow
//     skip-verification flags, and one whose cert cannot be read or
//     parsed is treated as genuine (no flag) rather than the reverse.

// deriveRealityPublicKey computes the X25519 public key for a REALITY
// private key. The stored form is base64 (URL-safe, usually unpadded);
// the common variants are all tried. "" when the input is not a
// 32-byte X25519 key in any of them.
func deriveRealityPublicKey(privateKey string) string {
	privateKey = strings.TrimSpace(privateKey)
	if privateKey == "" {
		return ""
	}
	var raw []byte
	var err error
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding, base64.URLEncoding,
		base64.RawStdEncoding, base64.StdEncoding,
	} {
		if raw, err = enc.DecodeString(privateKey); err == nil && len(raw) == 32 {
			break
		}
		raw = nil
	}
	if raw == nil {
		return ""
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
}

// realityPublicKey resolves the client-side REALITY public key for a
// realitySettings map in any stored shape: settings.publicKey first,
// then a top-level publicKey (the streamData-pruned shape), then
// derivation from the stored privateKey.
func realityPublicKey(rs map[string]any) string {
	if rs == nil {
		return ""
	}
	if inner, ok := rs["settings"].(map[string]any); ok {
		if pk, ok := inner["publicKey"].(string); ok && pk != "" {
			return pk
		}
	}
	if pk, ok := rs["publicKey"].(string); ok && pk != "" {
		return pk
	}
	if priv, ok := rs["privateKey"].(string); ok {
		return deriveRealityPublicKey(priv)
	}
	return ""
}

// realityFingerprint resolves the uTLS fingerprint for a REALITY
// client: the stored settings value when there is one, else "chrome"
// — the fingerprint every REALITY client defaults to and the one
// sing-box REQUIRES to build a reality outbound at all (it refuses a
// reality config with no uTLS block).
func realityFingerprint(rs map[string]any) string {
	if rs != nil {
		if inner, ok := rs["settings"].(map[string]any); ok {
			if fp, ok := inner["fingerprint"].(string); ok && fp != "" {
				return fp
			}
		}
		if fp, ok := rs["fingerprint"].(string); ok && fp != "" {
			return fp
		}
	}
	return "chrome"
}

// inboundCertPEMBytes resolves the PEM bytes of every certificate
// entry in a tlsSettings map, in stored order. A certificate entry
// carries the PEM either inline ("certificate": a string, or the
// panel's array of lines) or as a file path ("certificateFile")
// readable on this server. Entries with neither are skipped.
func inboundCertPEMBytes(tlsSettings map[string]any) [][]byte {
	certs, ok := tlsSettings["certificates"].([]any)
	if !ok {
		return nil
	}
	var out [][]byte
	for _, entry := range certs {
		certMap, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		var pemBytes []byte
		switch c := certMap["certificate"].(type) {
		case string:
			pemBytes = []byte(c)
		case []any:
			lines := make([]string, 0, len(c))
			for _, l := range c {
				if s, ok := l.(string); ok {
					lines = append(lines, s)
				}
			}
			pemBytes = []byte(strings.Join(lines, "\n"))
		case []string:
			pemBytes = []byte(strings.Join(c, "\n"))
		}
		if len(pemBytes) == 0 {
			if path, ok := certMap["certificateFile"].(string); ok && path != "" {
				if b, err := os.ReadFile(path); err == nil {
					pemBytes = b
				}
			}
		}
		if len(pemBytes) > 0 {
			out = append(out, pemBytes)
		}
	}
	return out
}

// firstInboundCert returns the first parseable certificate from a
// tlsSettings map's certificates list. nil when nothing parseable is
// found.
func firstInboundCert(tlsSettings map[string]any) *x509.Certificate {
	for _, pemBytes := range inboundCertPEMBytes(tlsSettings) {
		block, _ := pem.Decode(pemBytes)
		if block == nil {
			continue
		}
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
			return cert
		}
	}
	return nil
}

// inboundCertPEM returns the PEM text of the first parseable
// certificate in a tlsSettings map — the same certificate
// firstInboundCert parses — for generators that hand the certificate
// to a client as a trust anchor: the sing-box naive outbound pins the
// server certificate as a Cronet trusted root, the only trust
// override Cronet accepts (it has no insecure mode). "" when nothing
// parseable is stored.
func inboundCertPEM(tlsSettings map[string]any) string {
	for _, pemBytes := range inboundCertPEMBytes(tlsSettings) {
		block, _ := pem.Decode(pemBytes)
		if block == nil {
			continue
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			continue
		}
		return strings.TrimSpace(string(pemBytes)) + "\n"
	}
	return ""
}

// tlsSelfSigned reports whether the inbound's TLS certificate is
// self-signed, and the name a client should present as SNI for it
// (the cert's CN, else its first DNS SAN). The verdict is
// cryptographic — issuer identical to subject AND the signature
// verifying under the certificate's own public key — so a
// privately-CA-issued cert with a lookalike subject does not trip it,
// and an unreadable or absent certificate reports false.
func tlsSelfSigned(tlsSettings map[string]any) (bool, string) {
	if tlsSettings == nil {
		return false, ""
	}
	cert := firstInboundCert(tlsSettings)
	if cert == nil {
		return false, ""
	}
	name := cert.Subject.CommonName
	if name == "" && len(cert.DNSNames) > 0 {
		name = cert.DNSNames[0]
	}
	if !bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		return false, name
	}
	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		return false, name
	}
	return true, name
}

// streamSelfSigned is tlsSelfSigned for a whole stream-settings map.
func streamSelfSigned(stream map[string]any) (bool, string) {
	if stream == nil {
		return false, ""
	}
	tlsSettings, _ := stream["tlsSettings"].(map[string]any)
	return tlsSelfSigned(tlsSettings)
}
