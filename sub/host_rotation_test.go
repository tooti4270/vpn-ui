package sub

import (
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Rotation pools (inbound phase 1.3).

func TestSplitPool(t *testing.T) {
	if got := splitPool("a.example"); len(got) != 1 || got[0] != "a.example" {
		t.Fatalf("single: %v", got)
	}
	if got := splitPool(" a.example , b.example ,, c.example "); len(got) != 3 || got[1] != "b.example" {
		t.Fatalf("multi: %v", got)
	}
	if got := splitPool(""); got != nil {
		t.Fatalf("empty: %v", got)
	}
	if got := splitPool(" , "); got != nil {
		t.Fatalf("blank elements: %v", got)
	}
}

// Random picks always stay inside the pool, and a scoped service
// memoizes the pick so formats within one response agree.
func TestRotationRandomWithinPoolAndMemoized(t *testing.T) {
	s := &SubService{address: "panel.example", remarkModel: "-ieo", scope: &subScope{poolPicks: map[string]string{}, resolvedHosts: map[string]*model.InboundHost{}}}
	h := &model.InboundHost{Id: 7, Address: "a.example,b.example,c.example", SNI: "s1.example,s2.example", RotationMode: "random"}
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		fresh := &SubService{address: "panel.example", remarkModel: "-ieo", scope: &subScope{poolPicks: map[string]string{}, resolvedHosts: map[string]*model.InboundHost{}}}
		v := fresh.pickPool(h, "u@test", "address", h.Address)
		if v != "a.example" && v != "b.example" && v != "c.example" {
			t.Fatalf("pick outside pool: %q", v)
		}
		seen[v] = true
	}
	if len(seen) < 2 {
		t.Fatalf("random picks never varied: %v", seen)
	}
	// Same scope: repeated resolveHost returns the same copy/picks.
	r1 := s.resolveHost(h, "u@test")
	r2 := s.resolveHost(h, "u@test")
	if r1 != r2 {
		t.Fatalf("scoped resolveHost not memoized")
	}
	if r1.SNI != "s1.example" && r1.SNI != "s2.example" {
		t.Fatalf("sni pick outside pool: %q", r1.SNI)
	}
}

// Sticky picks: identical within a TTL bucket, identical across
// service instances (no stored state), and per-client.
func TestRotationStickyDeterministic(t *testing.T) {
	h := &model.InboundHost{Id: 3, Address: "a.example,b.example,c.example,d.example", RotationMode: "sticky", RotationTTLMinutes: 60}
	now := time.Date(2026, 11, 28, 10, 15, 0, 0, time.UTC)
	i1 := stickyPoolIndex("u@test", h.Id, h.RotationTTLMinutes, 4, now)
	i2 := stickyPoolIndex("u@test", h.Id, h.RotationTTLMinutes, 4, now.Add(30*time.Minute)) // same bucket
	if i1 != i2 {
		t.Fatalf("sticky pick changed within bucket: %d vs %d", i1, i2)
	}
	// TTL 0: stable forever.
	j1 := stickyPoolIndex("u@test", h.Id, 0, 4, now)
	j2 := stickyPoolIndex("u@test", h.Id, 0, 4, now.Add(24*365*time.Hour))
	if j1 != j2 {
		t.Fatalf("TTL 0 sticky pick not forever-stable: %d vs %d", j1, j2)
	}
	// Different clients (very likely) land on different elements over a
	// handful of identities; at minimum the pick must be a pure function
	// of the identity — same input, same output, via resolveHost on two
	// independent services.
	s1 := &SubService{remarkModel: "-ieo"}
	s2 := &SubService{remarkModel: "-ieo"}
	a := s1.resolveHost(h, "u@test").Address
	b := s2.resolveHost(h, "u@test").Address
	if a != b {
		t.Fatalf("sticky resolveHost disagrees across instances: %q vs %q", a, b)
	}
	if !strings.HasSuffix(a, ".example") {
		t.Fatalf("sticky address not from pool: %q", a)
	}
}

// A sticky host's generated link is identical across two independent
// generations (the cross-format agreement property, by construction).
func TestRotationStickyLinkStable(t *testing.T) {
	ib := hostTestInbound(t, hostTestStream)
	addHost(t, &model.InboundHost{
		InboundId: ib.Id, Remark: "H", Enable: true,
		Address: "a.example,b.example", SNI: "s1.example,s2.example",
		RotationMode: "sticky", RotationTTLMinutes: 0,
	})
	l1 := hostTestService().genVlessLink(ib, hostTestEmail)
	l2 := hostTestService().genVlessLink(ib, hostTestEmail)
	if l1 != l2 {
		t.Fatalf("sticky link not stable:\n%q\n%q", l1, l2)
	}
	if !strings.Contains(l1, "@a.example:") && !strings.Contains(l1, "@b.example:") {
		t.Fatalf("link address not from pool: %q", l1)
	}
	if !strings.Contains(l1, "sni=s1.example") && !strings.Contains(l1, "sni=s2.example") {
		t.Fatalf("link sni not from pool: %q", l1)
	}
}

// Single-value fields behave exactly as before 1.3 (no pool, no pick).
func TestRotationSingleValueUnchanged(t *testing.T) {
	ib := hostTestInbound(t, hostTestStream)
	addHost(t, &model.InboundHost{InboundId: ib.Id, Remark: "H", Address: "one.example", SNI: "sni.example", Enable: true, RotationMode: "sticky"})
	s := hostTestService()
	got := s.genVlessLink(ib, hostTestEmail)
	if !strings.Contains(got, "@one.example:") || !strings.Contains(got, "sni=sni.example") {
		t.Fatalf("single-value host changed: %q", got)
	}
}
