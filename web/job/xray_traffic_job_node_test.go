package job

import (
	"testing"

	"github.com/mhsanaei/3x-ui/v2/xray"
)

// Node client traffics arrive from the agent with no source inbound (the
// agent's counters are per email, like the local core's). The job stamps
// them with the per-node email -> inbound map before folding: an email the
// map resolves gets that inbound's id, an ambiguous one (mapped to 0) and an
// unmapped one stay 0 — "unknown", which the billing reads as the max across
// the account's memberships. A record already stamped is left alone.
func TestStampSourceInboundForNodeTraffics(t *testing.T) {
	records := []*xray.ClientTraffic{
		{Email: "solo@example.com", Up: 10},
		{Email: "duo@example.com", Up: 20},
		{Email: "ghost@example.com", Up: 30},
		{Email: "pre@example.com", InboundId: 99, Up: 40},
	}
	idByEmail := map[string]int{
		"solo@example.com": 7,
		"duo@example.com":  0, // served by two inbounds on the node: ambiguous
	}
	out := stampSourceInbound(records, idByEmail)
	want := []int{7, 0, 0, 99}
	for i, rec := range out {
		if rec.InboundId != want[i] {
			t.Errorf("record %d (%s) InboundId = %d, want %d", i, rec.Email, rec.InboundId, want[i])
		}
	}
}
