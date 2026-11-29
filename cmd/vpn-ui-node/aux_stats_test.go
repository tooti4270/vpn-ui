package main

// Parser / planner tests for the node-side auxiliary accounting and
// limits (fix section 3): the wire formats are the engines' own, the
// direction mappings are the panel's empirically proven ones, and the
// IP-limit planner mirrors web/service/sidecar_limits.go exactly.

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/xray"

	"google.golang.org/protobuf/encoding/protowire"
)

func TestParseMitaMetrics(t *testing.T) {
	out := []byte("2026/01/01 00:00:00 INFO starting\n{\"users\":{\"a@x\":{\"DownloadBytes\":300,\"UploadBytes\":120},\"b@x\":{\"DownloadBytes\":0,\"UploadBytes\":7}}}\n")
	got, err := parseMitaMetrics(out)
	if err != nil {
		t.Fatalf("parseMitaMetrics: %v", err)
	}
	want := map[string][2]int64{"a@x": {120, 300}, "b@x": {7, 0}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseMitaMetrics = %v, want %v ([up, down] per user)", got, want)
	}
	if _, err := parseMitaMetrics([]byte("no json here")); err == nil {
		t.Fatal("garbage input parsed without error")
	}
}

func TestParseTTClientRowsDirection(t *testing.T) {
	// The endpoint's labels are swapped (proven on the panel side):
	// "inbound" is the client's DOWNload, "outbound" its UPload.
	out := []byte(`[{"username":"a@x","ip":"198.51.100.7","sessions":1,"inbound":900,"outbound":40},{"username":"","inbound":5,"outbound":5}]`)
	rows, err := parseTTClientRows(out)
	if err != nil {
		t.Fatalf("parseTTClientRows: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows = %v, want the one named account", rows)
	}
	if rows[0].Up != 40 || rows[0].Down != 900 {
		t.Fatalf("direction mapping wrong: up=%d down=%d, want 40/900", rows[0].Up, rows[0].Down)
	}
}

func TestParseSingboxStatsResponseAndFold(t *testing.T) {
	// Build a QueryStatsResponse by hand: repeated Stat{ name=1, value=2 }.
	stat := func(name string, value int64) []byte {
		var s []byte
		s = protowire.AppendTag(s, 1, protowire.BytesType)
		s = protowire.AppendString(s, name)
		s = protowire.AppendTag(s, 2, protowire.VarintType)
		s = protowire.AppendVarint(s, uint64(value))
		return s
	}
	var resp []byte
	for _, st := range []struct {
		n string
		v int64
	}{
		{"user>>>a@x>>>traffic>>>uplink", 100},
		{"user>>>a@x>>>traffic>>>downlink", 250},
		{"inbound>>>in-1>>>traffic>>>uplink", 100},
		{"inbound>>>in-1>>>traffic>>>downlink", 250},
		{"inbound>>>other>>>traffic>>>uplink", 999},
	} {
		resp = protowire.AppendTag(resp, 1, protowire.BytesType)
		resp = protowire.AppendBytes(resp, stat(st.n, st.v))
	}
	stats, err := parseSingboxStatsResponse(resp)
	if err != nil {
		t.Fatalf("parseSingboxStatsResponse: %v", err)
	}
	if stats["user>>>a@x>>>traffic>>>downlink"] != 250 {
		t.Fatalf("stats = %v", stats)
	}
	inbound, clients := foldSingboxStats(stats, map[string]bool{"in-1": true})
	if len(clients) != 1 || clients[0].Email != "a@x" || clients[0].Up != 100 || clients[0].Down != 250 {
		t.Fatalf("clients = %+v", clients)
	}
	// The "other" tag is not in the applied config: filtered out, so a
	// stale counter can never bill a removed inbound.
	if len(inbound) != 1 || inbound[0].Tag != "in-1" || inbound[0].Up != 100 || inbound[0].Down != 250 {
		t.Fatalf("inbound = %+v", inbound)
	}
}

func TestPlanAuxIPLimitCuts(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	mk := func(id, ip string, plus int) auxClashConnection {
		return auxClashConnection{ID: id, Tag: "in-1", User: "a@x", SourceIP: ip, Start: base.Add(time.Duration(plus) * time.Second)}
	}
	conns := []auxClashConnection{
		mk("oldest", "198.51.100.1", 0),
		mk("middle", "198.51.100.2", 10),
		mk("newest", "198.51.100.3", 20),
		// Loopback is never cut (the shadowtls detour rides it).
		{ID: "loop", Tag: "in-1", User: "a@x", SourceIP: "127.0.0.1", Start: base},
		// Unattributed rows are never cut.
		{ID: "anon", Tag: "in-1", User: "", SourceIP: "198.51.100.9", Start: base},
		// Another account's rows are not this account's problem.
		{ID: "other", Tag: "in-1", User: "b@x", SourceIP: "198.51.100.10", Start: base},
	}
	caps := map[string]map[string]auxIPCap{
		"in-1": {"a@x": {Limit: 1, Strategy: "reject"}},
	}
	cuts := planAuxIPLimitCuts(conns, caps)
	// reject keeps the EARLIEST address: the two newer IPs are cut.
	if len(cuts) != 2 {
		t.Fatalf("cuts = %v, want 2 connections", cuts)
	}
	got := map[string]bool{}
	for _, c := range cuts {
		got[c.ID] = true
	}
	if !got["middle"] || !got["newest"] || got["oldest"] {
		t.Fatalf("cut set = %v, want middle+newest", got)
	}
	// accept keeps the NEWEST address instead.
	caps["in-1"]["a@x"] = auxIPCap{Limit: 1, Strategy: "accept"}
	cuts = planAuxIPLimitCuts(conns, caps)
	got = map[string]bool{}
	for _, c := range cuts {
		got[c.ID] = true
	}
	if len(cuts) != 2 || !got["oldest"] || !got["middle"] || got["newest"] {
		t.Fatalf("accept-strategy cut set = %v, want oldest+middle", got)
	}
}

func TestAuxShapeCommands(t *testing.T) {
	shapes := []auxShape{{Port: 8443, TCP: true, DownBps: 2_000_000, UpBps: 1_000_000}}
	cmds := auxShapeCommands("eth0", shapes)
	joined := ""
	for _, c := range cmds {
		joined += strings.Join(c, " ") + "\n"
	}
	for _, want := range []string{"htb", "classid 1:10", "rate 2000000bps", "dport 8443", "sport 8443"} {
		if !strings.Contains(joined, want) {
			t.Errorf("shape plan missing %q:\n%s", want, joined)
		}
	}
	if td := auxShapeTeardownCommands("eth0"); len(td) == 0 {
		t.Fatal("teardown plan is empty")
	}
}

func TestSynthesizeDetourTotals(t *testing.T) {
	clients := []*xray.ClientTraffic{
		{Email: "a@x", Up: 10, Down: 100},
		{Email: "b@x", Up: 20, Down: 200},
		{Email: "c@x", Up: 1, Down: 1},
	}
	detourUsers := map[string][]string{"inbound-28501": {"a@x", "b@x"}}
	out := synthesizeDetourTotals(nil, clients, detourUsers)
	if len(out) != 1 || out[0].Tag != "inbound-28501" || out[0].Up != 30 || out[0].Down != 300 {
		t.Fatalf("synthesized = %+v, want the detour users' sum under the shadowtls tag", out)
	}
	// A real inbound counter wins: no synthesis on top of it.
	real := []*xray.Traffic{{IsInbound: true, Tag: "inbound-28501", Up: 31, Down: 301}}
	out = synthesizeDetourTotals(real, clients, detourUsers)
	if len(out) != 1 || out[0].Up != 31 {
		t.Fatalf("real counter overwritten: %+v", out)
	}
	// Zero traffic synthesizes nothing.
	out = synthesizeDetourTotals(nil, nil, detourUsers)
	if len(out) != 0 {
		t.Fatalf("zero-traffic synthesis = %+v", out)
	}
}
