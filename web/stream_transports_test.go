package web

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// QUIC and plain HTTP (H2) transports (inbound phase 2.5) ARE offered —
// but they are not served by the bundled Xray core, which removed both
// (QUIC in core v24.9.7, HTTP in v24.12.15; `xray run -test` refuses
// them, proven against the binary). They run on the panel's built-in
// sing-box sidecar instead (web/service/singbox.go, self-built sing-box
// v1.12.12 with_v2ray_api): the Xray render excludes sidecar inbounds,
// the sidecar renders and accounts them, and save validation keeps them
// local-only for vless/vmess/trojan. This test pins the form/model half
// of that behaviour, replacing the earlier docs-only pin
// (TestRemovedTransportsStayUnoffered) that kept them unoffered while
// they had no runtime.
func TestSidecarTransportsOffered(t *testing.T) {
	form, err := fs.ReadFile(htmlFS, "html/form/stream/stream_settings.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, opt := range []string{`value="quic"`, `value="http"`} {
		if !strings.Contains(string(form), opt) {
			t.Errorf("stream settings do not offer %s, a sidecar transport", opt)
		}
	}
	if !strings.Contains(string(form), "sing-box") {
		t.Error("stream settings do not carry the sing-box sidecar note")
	}
	for _, partial := range []string{"form/streamQUIC", "form/streamHTTP"} {
		if !strings.Contains(string(form), partial) {
			t.Errorf("stream settings do not render %s", partial)
		}
	}
	quicForm, err := fs.ReadFile(htmlFS, "html/form/stream/stream_quic.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, bind := range []string{"inbound.stream.quic.security", "inbound.stream.quic.key", "inbound.stream.quic.headerType"} {
		if !strings.Contains(string(quicForm), bind) {
			t.Errorf("quic partial lacks binding %s", bind)
		}
	}
	httpForm, err := fs.ReadFile(htmlFS, "html/form/stream/stream_http.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, bind := range []string{"inbound.stream.http.host", "inbound.stream.http.path", "inbound.stream.http.method"} {
		if !strings.Contains(string(httpForm), bind) {
			t.Errorf("http partial lacks binding %s", bind)
		}
	}

	model, err := fs.ReadFile(assetsFS, "assets/js/model/inbound.js")
	if err != nil {
		t.Fatal(err)
	}
	// The model must round-trip both settings blobs (line-anchored so
	// "xhttpSettings:" cannot trip the "httpSettings:" check).
	for _, key := range []string{"quicSettings", "httpSettings"} {
		re := regexp.MustCompile(`(?m)^\s+` + key + `:`)
		if !re.Match(model) {
			t.Errorf("inbound model does not emit %q for the sidecar transports", key)
		}
	}
	for _, key := range []string{"network === 'quic'", "network === 'http'"} {
		if !strings.Contains(string(model), key) {
			t.Errorf("inbound model vmess generation lacks %q", key)
		}
	}
	if !strings.Contains(string(model), `case "quic":`) {
		t.Error("inbound model link generation lacks the quic param case")
	}
	// XHTTP stays offered: it is unrelated to the sidecar and remains
	// the core's own H2/H3 transport.
	if !strings.Contains(string(form), `value="xhttp"`) {
		t.Error("xhttp is no longer offered")
	}
}
