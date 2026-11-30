package main

import (
	"strings"
	"testing"
)

// The agent's decoy is the node half of the panel's ingress default
// route (inbound phase 2.2/2.3): the port must stay the panel's
// service.DecoyPort (18099) and the page the same frozen static page,
// because rendered configs name the port on both sides of the push.
func TestDecoyContract(t *testing.T) {
	if decoyPort != 18099 {
		t.Fatalf("decoyPort = %d, want 18099 (panel service.DecoyPort)", decoyPort)
	}
	if !strings.Contains(decoyPage, "temporarily unavailable") {
		t.Error("decoy page missing its maintenance text")
	}
	for _, leak := range []string{"vpn-ui", "3x-ui", "x-ui", "Xray"} {
		if strings.Contains(decoyPage, leak) {
			t.Errorf("decoy page leaks %q", leak)
		}
	}
}
