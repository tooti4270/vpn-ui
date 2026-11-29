package service

import (
	"crypto/tls"
	"net"
	"testing"
	"time"
)

func TestParseRealityTarget(t *testing.T) {
	ok := map[string]int{"example.com": 443, "example.com:8443": 8443, "1.2.3.4:443": 443}
	for in, port := range ok {
		_, p, err := ParseRealityTarget(in)
		if err != nil || p != port {
			t.Errorf("ParseRealityTarget(%q) = port %d, err %v; want %d", in, p, err, port)
		}
	}
	for _, in := range []string{"", "https://example.com", "example.com/path", "example.com:0", "example.com:70000", "exa mple.com", "user@example.com"} {
		if _, _, err := ParseRealityTarget(in); err == nil {
			t.Errorf("ParseRealityTarget(%q): want error", in)
		}
	}
}

// TestProbeRealityTargetLocalTLS probes a local TLS listener with a
// self-signed cert: reachable, TLS reported, cert marked invalid
// (untrusted) — the reporting path, not a handshake failure.
func TestProbeRealityTargetLocalTLS(t *testing.T) {
	cert, err := tls.X509KeyPair([]byte(testCertPEM), []byte(testKeyPEM))
	if err != nil {
		t.Fatalf("keypair: %v", err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { defer c.Close(); _ = c.(*tls.Conn).Handshake(); time.Sleep(50 * time.Millisecond) }(c)
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	res, err := ProbeRealityTarget("127.0.0.1:" + port)
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if !res.Reachable || res.TLSVersion == "" {
		t.Errorf("probe = %+v; want reachable with a TLS version", res)
	}
	if res.CertValid {
		t.Errorf("self-signed cert must not report valid: %+v", res)
	}
	if res.Verdict == "" {
		t.Error("verdict must not be empty")
	}
}

func TestProbeRealityTargetUnreachable(t *testing.T) {
	res, err := ProbeRealityTarget("127.0.0.1:1")
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if res.Reachable {
		t.Errorf("port 1 must be unreachable: %+v", res)
	}
}

const testCertPEM = `-----BEGIN CERTIFICATE-----
MIIDCTCCAfGgAwIBAgIUXtenzG599wuCOrVgpDHMl+majMswDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTEyODA3MjgwNloXDTM2MTEy
NTA3MjgwNlowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEA1cjYdXM9krZXE+l4rl4KcSEg//zxrcoTYz4FsvsDNgg1
KqEuNcBxLVYt/9OcxI4T67BSKbSYbS2hfY48MZS4CSDoc6vWYvOol7Od5VOKAu+X
URjKYQQkxuJTa+HQA0MXGCOVD9xoBX+RYtg414Cs+/APDDp3FtTIMM7q5RjdpJIi
CPLUS2nNVrVzxPpGWtUJ7X0BwBU9zuLTNKoMD2I3eRY3PwWSxmOFMP9YsqjprYsu
rb+PaGahlqHFmO3YBGVlUs8Nt9sr2DSwVg1+b/nitGf+2bVLBo9KrUOuxZcvR7jf
7nCZuPfj/neXHBk6+H9UCUX7mRjMECAJFUQdMFP8IwIDAQABo1MwUTAdBgNVHQ4E
FgQUBEVCjy0FqC1Fvc78HJ5GuirrHgcwHwYDVR0jBBgwFoAUBEVCjy0FqC1Fvc78
HJ5GuirrHgcwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAszvE
QXQpWiYcXC/DhUX95pCcAr/RNYBs7lUSI0+wi1r6FyqXeDwcySQvhdPI+aAqLBgD
I5j6FipgWczyd5kE9Xp5AebCT9aexw8XSdv96k9UBl8CDzlC/wnKnbSaZ3YAtNZN
ZMy3zelKk6XS520EKtPQQKdICqh5z9KdZwVLOsydEwiMez87fvWRDvN+bCBCUFpM
KKftAN4pu3zpIXT7VOzDOV5d2coPArRXZmPxOcMhssPjsrG6/tY/jqg+4V2hBq/d
hLbrUBY2Et7CxO2zhToIRTSb9oktKX0Bum6JX9yw7pO7emB81BMSiGGjGYveRGd3
erBTaK8NHXDm/hzK2w==
-----END CERTIFICATE-----
`
const testKeyPEM = `-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDVyNh1cz2StlcT
6XiuXgpxISD//PGtyhNjPgWy+wM2CDUqoS41wHEtVi3/05zEjhPrsFIptJhtLaF9
jjwxlLgJIOhzq9Zi86iXs53lU4oC75dRGMphBCTG4lNr4dADQxcYI5UP3GgFf5Fi
2DjXgKz78A8MOncW1MgwzurlGN2kkiII8tRLac1WtXPE+kZa1QntfQHAFT3O4tM0
qgwPYjd5Fjc/BZLGY4Uw/1iyqOmtiy6tv49oZqGWocWY7dgEZWVSzw232yvYNLBW
DX5v+eK0Z/7ZtUsGj0qtQ67Fly9HuN/ucJm49+P+d5ccGTr4f1QJRfuZGMwQIAkV
RB0wU/wjAgMBAAECggEARmStXbMV/baboptYWPXvM0QI1TGpNKPa0W1NPBtp+cMn
GoPbLujQe3CqkdfQgWoVBiDXVRM5s414ZNrOWDcTiDH1SI02+PspMtZ6cdYZlhDl
PtdOYDaYk4JXnKjMsR5IvvKMdR4KhHD2Ytk2kkM08nofwlOH/hUPW/7uGoSfCr5X
YvuQMLDwDYlAyIV9cZAgMZ/UHe7MiJHkmWoLRQqdsmWOmwpHpzcAKAXtONv5B5tV
oXjGHeNcFS6RdprQ26hn5XhkJK8PclzVVYeQqusAxTknCVNBjer6eBbuS/qirHMf
3sY4B/Ehw2wTzVPY9j/d+XJrMrc2GStMtZaVmCl6YQKBgQDxMyn7fg7wZp1QdJmK
PDkxZqFvG6QTXIVyc3cEhYsgwYEDTVIf++1tvk1iymByNp9iyswZff2Y3MuGXZku
/e50kya7zcr6uym+O1l6iVT7Qd4P40yWgfBdHJStoXNpTi/CqgTmEzOsmnRZ7cuA
JgdkXXdXikEpMrwzwwoO8oaQoQKBgQDi5wi7zkLNP8yEyLI8HbBFYrp0PvdL5XYm
7J9fgJyvDp6UpqyQxN2zGQJRgUX7jzBNlpVX9BW+V/59qk6KEZtcCkRiP7lvdHuA
Jh3flQ235z++kTaUOX9NYflK6DVGikqrRp1EpHo2O77GOYMzBiJmiSgEC/dzBzn4
RXDX3q7iQwKBgAhau1OItD/DbiOBRmgxWdHKOkE89dvt0nl6Yl73uS/zQ+K3ZObS
tRCeDNQlKl4KYk7rs1IWuRf4XdxTlaC5Du9ewXKz2BoDLZj3OUwzQYxKZcSrHNYB
vi+bc9LnyrWVDbZyaSUG+T07RFhxEiFoL81cJ2wSz9r7dOVeFhUadWrBAoGBAIhC
LaB6kOso8OyciUxIl95TF51PYrqVJYridiKn3W/S27BxFxgo4On4jsfbVednaZ5u
W2jiD1yrAwz8BQYs5Js1HzPRCM7BqJigSzhFDmPt3v3VvmzsymHx//7Xy4Z87bJF
SZQ7IZkH79yiFQPDH01r+DfV59eP82QAb29zLpp5AoGAGT0OBM0B9WetkPzxfhTg
91JjLOxaGxlDNghaRPX3K6kkzsj1DFnNTlxWwlKDjb8aWZRQwv6b5Q0UR48HtUAK
L9s3TgP0kOtoawrnk0kMs5rX1W9YAWn1TcnV/YCE7fqlhNOOu8mftOAy0N9Xqdx1
J+2xIDNhkct1xuqRj2dMTkQ=
-----END PRIVATE KEY-----
`
