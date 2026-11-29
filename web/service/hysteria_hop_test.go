package service

import (
	"strings"
	"testing"
)

// Port hopping server side (1.9): the managed nft table renders a
// REDIRECT of the hop range to the listen port, deterministically.
func TestBuildHyHopNFT(t *testing.T) {
	out := buildHyHopNFT([]hyHopInbound{
		{ListenPort: 8443, Start: 30000, End: 30100},
		{ListenPort: 443, Start: 20000, End: 20100},
	})
	if !strings.Contains(out, "table ip vpnui_hyhop") {
		t.Errorf("missing table header:\n%s", out)
	}
	if !strings.Contains(out, "udp dport 20000-20100 redirect to :443") {
		t.Errorf("missing redirect for 443:\n%s", out)
	}
	if !strings.Contains(out, "udp dport 30000-30100 redirect to :8443") {
		t.Errorf("missing redirect for 8443:\n%s", out)
	}
	if strings.Index(out, "redirect to :443") > strings.Index(out, "redirect to :8443") {
		t.Errorf("rules must be sorted by listen port:\n%s", out)
	}
	// Locally originated packets never traverse PREROUTING, so the same
	// rules must also live on an OUTPUT chain or an on-box client cannot
	// use a hop port at all.
	if !strings.Contains(out, "chain output") || !strings.Contains(out, "type nat hook output") {
		t.Errorf("missing output chain:\n%s", out)
	}
	if n := strings.Count(out, "udp dport 20000-20100 redirect to :443"); n != 2 {
		t.Errorf("hop rule must appear in both chains, found %d:\n%s", n, out)
	}
}

func TestParseHyHopPorts(t *testing.T) {
	if s, e, ok := parseHyHopPorts(`{"hopPorts":"20000:20100"}`); !ok || s != 20000 || e != 20100 {
		t.Errorf("parse = %d,%d,%v", s, e, ok)
	}
	for _, bad := range []string{`{}`, `{"hopPorts":"x"}`, `{"hopPorts":"20100:20000"}`, `not json`} {
		if _, _, ok := parseHyHopPorts(bad); ok {
			t.Errorf("parseHyHopPorts(%s) must fail", bad)
		}
	}
}
