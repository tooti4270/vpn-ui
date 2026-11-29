package service

import (
	"encoding/pem"
	"testing"
)

// The tt:// deep-link format pin (phase 2.11). The expected link below
// was produced for these exact fields by upstream's OWN reference
// encoder (scripts/config_to_deeplink.py in the TrustTunnel v1.3.1
// repo, the same TLV encoder the endpoint's -f deeplink export uses),
// and the endpoint binary's own export for a live sandbox config was
// verified to decode to the identical TLV field set (version=2,
// hostname, username, password, address, certificate DER) in the
// phase-2.11 battery. If BuildTrustTunnelLink drifts from the format —
// a tag, the QUIC varint framing, the field order, the unpadded
// base64url — this test fails byte-for-byte.
const trusttunnelFixtureCertPEM = `-----BEGIN CERTIFICATE-----
MIIDLjCCAhagAwIBAgIUWGYp3gM808ZwFxGTx3QNfHBDBJ8wDQYJKoZIhvcNAQEL
BQAwGTEXMBUGA1UEAwwOdHQuZXhhbXBsZS5jb20wHhcNMjYxMTI4MTE0MDQ1WhcN
MzYxMTI1MTE0MDQ1WjAZMRcwFQYDVQQDDA50dC5leGFtcGxlLmNvbTCCASIwDQYJ
KoZIhvcNAQEBBQADggEPADCCAQoCggEBALJ8n9tpzL0OQHFDejIXk9KDXwktpAA6
W1vgv8jQVM7D90/FkOY6so3X+prJkA3ydRQlrOXD1ojfCr+vqBo9YrAzTUbvmjIC
UAdF9lpQy47ZsmLgeeJOJRfrVzo704iOU76jluBXfNtVrC78AAmGEmEdvMjbMRbw
Cj2gKQKYhw5jTSv4FoTTCc59VvInsIXRDoYLz/5kKCHXI0GKpUD3F2lS8CoKJV9T
z+OsNYwECWH5hCVfy4So/oEUTSSAjnTukWOd+IKU4Z+FD2thRlFM2Ks6dNf2Ak3p
oOUapmYukEKK6wtOVqYNT2N7ZTOeSy9IzuC95MI3Zz7bCkDJWvZbxbUCAwEAAaNu
MGwwHQYDVR0OBBYEFAXANmmHWI3eqJk6aVHuXOP99UGEMB8GA1UdIwQYMBaAFAXA
NmmHWI3eqJk6aVHuXOP99UGEMA8GA1UdEwEB/wQFMAMBAf8wGQYDVR0RBBIwEIIO
dHQuZXhhbXBsZS5jb20wDQYJKoZIhvcNAQELBQADggEBAGqviRd5o8iK15I/IVN8
SOVyphjwS5r6EId+sJZdQr9NWOVqG+/b8t6mPK8u8JcbY/5qcMC7wM/VohQYuPUH
ZYi6TjqV5HFY71cgWzfchuG+ndsK9gvuT++xIO85RuMJ5N0DgNK5tlT2AhuJqOK3
3E+ShM0vt1x0/Ec2B8jk25QCJ33Tql6OhLBhenjzFimisWHULNLTiU9IRdT1MFeS
7jM/f//0heWhvh/jsoChNu9EQuuGpEeUEBXc5GcqyGlFFj5y4/bC4sHx4wgMxcFI
pt1qgkcXyOTZUcNvvcTS8JL6bGGHrILL7UR4HR43kuRLEoWfaTPAM0fTzVw6C6Oc
IG4=
-----END CERTIFICATE-----
`

const trusttunnelFixtureLink = "tt://?AAECAQ50dC5leGFtcGxlLmNvbQURYWxpY2VAZXhhbXBsZS5jb20GDmFsaWNlLXBhc3MtMTIzAg8yMDMuMC4xMTMuNzo0NDMIQzIwggMuMIICFqADAgECAhRYZineAzzTxnAXEZPHdA18cEMEnzANBgkqhkiG9w0BAQsFADAZMRcwFQYDVQQDDA50dC5leGFtcGxlLmNvbTAeFw0yNjExMjgxMTQwNDVaFw0zNjExMjUxMTQwNDVaMBkxFzAVBgNVBAMMDnR0LmV4YW1wbGUuY29tMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsnyf22nMvQ5AcUN6MheT0oNfCS2kADpbW-C_yNBUzsP3T8WQ5jqyjdf6msmQDfJ1FCWs5cPWiN8Kv6-oGj1isDNNRu-aMgJQB0X2WlDLjtmyYuB54k4lF-tXOjvTiI5TvqOW4Fd821WsLvwACYYSYR28yNsxFvAKPaApApiHDmNNK_gWhNMJzn1W8iewhdEOhgvP_mQoIdcjQYqlQPcXaVLwKgolX1PP46w1jAQJYfmEJV_LhKj-gRRNJICOdO6RY534gpThn4UPa2FGUUzYqzp01_YCTemg5RqmZi6QQorrC05Wpg1PY3tlM55LL0jO4L3kwjdnPtsKQMla9lvFtQIDAQABo24wbDAdBgNVHQ4EFgQUBcA2aYdYjd6omTppUe5c4_31QYQwHwYDVR0jBBgwFoAUBcA2aYdYjd6omTppUe5c4_31QYQwDwYDVR0TAQH_BAUwAwEB_zAZBgNVHREEEjAQgg50dC5leGFtcGxlLmNvbTANBgkqhkiG9w0BAQsFAAOCAQEAaq-JF3mjyIrXkj8hU3xI5XKmGPBLmvoQh36wll1Cv01Y5Wob79vy3qY8ry7wlxtj_mpwwLvAz9WiFBi49QdliLpOOpXkcVjvVyBbN9yG4b6d2wr2C-5P77Eg7zlG4wnk3QOA0rm2VPYCG4mo4rfcT5KEzS-3XHT8RzYHyOTblAInfdOqXo6EsGF6ePMWKaKxYdQs0tOJT0hF1PUwV5LuMz9___SF5aG-H-OygKE270RC64akR5QQFdzkZyrIaUUWPnLj9sLiwfHjCAzFwUim3WqCRxfI5NlRw2-9xNLwkvpsYYesgsvtRHgdHjeS5EsShZ9pM8AzR9PNXDoLo5wgbg"

func TestTrustTunnelLinkMatchesEndpointExport(t *testing.T) {
	block, _ := pem.Decode([]byte(trusttunnelFixtureCertPEM))
	if block == nil {
		t.Fatal("fixture cert is not PEM")
	}
	got := BuildTrustTunnelLink("tt.example.com", "203.0.113.7:443", "alice@example.com", "alice-pass-123", block.Bytes)
	if got != trusttunnelFixtureLink {
		t.Fatalf("constructed link drifts from the reference encoder's output:\n got: %s\nwant: %s", got, trusttunnelFixtureLink)
	}
}

func TestTrustTunnelVarint(t *testing.T) {
	// RFC 9000 §16 reference values.
	for v, want := range map[uint64][]byte{
		0:   {0x00},
		63:  {0x3f},
		64:  {0x40, 0x40},
		16383: {0x7f, 0xff},
		16384: {0x80, 0x00, 0x40, 0x00},
	} {
		got := ttVarint(v)
		if len(got) != len(want) {
			t.Fatalf("ttVarint(%d) = %x, want %x", v, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("ttVarint(%d) = %x, want %x", v, got, want)
			}
		}
	}
}
