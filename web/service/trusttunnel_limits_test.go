package service

import (
	"fmt"
	"testing"
)

// The rows parser must keep the address and session count the IP-limit
// worker needs, alongside the counters the accounting fold consumes.
func TestParseTrustTunnelClientRows(t *testing.T) {
	out := []byte(`[{"username":"alice@example.com","ip":"203.0.113.8","sessions":2,"inbound":1000,"outbound":250},{"username":"bob@example.com","ip":null,"sessions":0,"inbound":7,"outbound":3},{"username":"","ip":"203.0.113.9","sessions":1,"inbound":0,"outbound":0}]`)
	rows, err := parseTrustTunnelClientRows(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("rows = %v, want 2 (empty-name row dropped)", rows)
	}
	alice := rows[0]
	if alice.Username != "alice@example.com" || alice.IP != "203.0.113.8" || alice.Sessions != 2 {
		t.Errorf("alice = %+v", alice)
	}
	if alice.Down != 1000 || alice.Up != 250 {
		t.Errorf("alice counters = up %d down %d, want the swapped-label fold (inbound=Down, outbound=Up)", alice.Up, alice.Down)
	}
	if rows[1].IP != "" || rows[1].Sessions != 0 {
		t.Errorf("bob = %+v, want empty IP and 0 sessions", rows[1])
	}
}

// NOTE: there is deliberately no live-IP attribution test here. The
// live probe recorded in trusttunnel.go (fix section 2) showed the
// endpoint never joins an account's row to its live addresses, so the
// IP limit is documented as not enforced for this family instead of
// being built on the anonymous rows.
var _ = fmt.Sprint
