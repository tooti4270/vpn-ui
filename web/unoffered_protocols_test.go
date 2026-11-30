package web

import (
	"io/fs"
	"strings"
	"testing"
)

// Graduated protocols that must STAY offered (phases 2.9–2.11):
// shadowtls and snell arrived with the sing-box sidecar (pin v1.14.6),
// mieru as a bundled managed daemon (`mita` v3.40.0), and trusttunnel
// the same way (endpoint v1.3.1) — each proven end-to-end before its
// form landed. A protocol may only leave this list by joining the
// unoffered pin below in the same commit that removes its runtime
// path — never by silently dropping the form or the JS name while the
// daemon remains.
func TestAllGraduatedProtocolsStayOffered(t *testing.T) {
	model, err := fs.ReadFile(assetsFS, "assets/js/model/inbound.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"shadowtls", "snell", "mieru", "trusttunnel"} {
		if !strings.Contains(string(model), "'"+name+"'") {
			t.Errorf("%s (graduated protocol with a proven runtime path) is no longer offered in inbound.js", name)
		}
		form, err := fs.ReadFile(htmlFS, "html/form/protocol/"+name+".html")
		if err != nil || !strings.Contains(string(form), `{{define "form/`+name+`"}}`) {
			t.Errorf("the %s protocol form is missing or mis-named: %v", name, err)
		}
	}
}

// MASQUE is OFFERED (fix section 4). It was unoffered in the phase-2.4
// window because the then-bundled core — the Sir-MmD fork on upstream
// v26.4.17 — had no masque transport, while MASQUE first shipped in
// upstream v26.9.30. The bundled core is now upstream v26.11.9 plus the
// local patch set (build/core/PORTING.md), which carries the transport,
// and acceptance was re-proven against the bundled binary before the
// gates came off. The pin inverts the old TestMasqueStaysUnoffered:
// neither protocol picker may exclude masque anymore. The other halves
// are pinned where they live: create/validate/render in web/service
// (TestValidateMasqueSettings / TestMasqueCreateIsAccepted /
// TestMasqueInboundIsRendered) and subscription delivery through
// sub.SubService.getInboundsBySubId.
func TestMasqueStaysOffered(t *testing.T) {
	for _, form := range []string{"html/form/inbound.html", "html/form/inbound_legacy.html"} {
		body, err := fs.ReadFile(htmlFS, form)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(body), `v-if="p !== 'masque'"`) {
			t.Errorf("%s excludes masque from its protocol picker: the bundled core (upstream v26.11.9 + patch set) has the masque transport — see the comment above this test", form)
		}
	}
}
