package service

import (
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func joinCmds(cmds [][]string) []string {
	out := make([]string, len(cmds))
	for i, c := range cmds {
		out[i] = strings.Join(c, " ")
	}
	return out
}

func hasCmd(cmds []string, want string) bool {
	for _, c := range cmds {
		if c == want {
			return true
		}
	}
	return false
}

// The tc plan: an htb tree whose default class leaves all other
// traffic alone, one class per capped port fed by sport filters in
// both families and both IP versions, and an ingress policer per
// upload-capped port with a sane burst.
func TestShapeCommands(t *testing.T) {
	shapes := []portShape{
		{Port: 8443, TCP: true, DownBps: 262144, UpBps: 131072},  // shadowtls-like
		{Port: 12099, TCP: true, UDP: true, DownBps: 524288},     // trusttunnel-like, no up cap
		{Port: 39101, UDP: true, UpBps: 65536},                   // mieru-udp-like, no down cap
	}
	cmds := joinCmds(shapeCommands("eth0", shapes))

	if !hasCmd(cmds, "qdisc add dev eth0 root handle 1: htb default 999") {
		t.Error("missing htb root")
	}
	if !hasCmd(cmds, "class add dev eth0 parent 1: classid 1:999 htb rate 100000mbit ceil 100000mbit") {
		t.Error("missing unshaped default class")
	}
	// Port 8443 is shapes[0] -> class 1:10 at 262144 B/s both ways capped.
	if !hasCmd(cmds, "class add dev eth0 parent 1: classid 1:10 htb rate 262144bps ceil 262144bps") {
		t.Error("missing 8443 egress class")
	}
	if !hasCmd(cmds, "filter add dev eth0 parent 1: protocol ip priority 1 u32 match ip protocol 6 0xff match ip sport 8443 0xffff flowid 1:10") {
		t.Error("missing 8443 tcp/ip filter")
	}
	foundV6 := false
	for _, c := range cmds {
		if strings.Contains(c, "protocol ipv6") && strings.Contains(c, "sport 8443") {
			foundV6 = true
		}
	}
	if !foundV6 {
		t.Error("missing 8443 ipv6 filter")
	}
	// No UDP filter for the TCP-only port.
	for _, c := range cmds {
		if strings.Contains(c, "sport 8443") && strings.Contains(c, "protocol 17") {
			t.Errorf("udp filter for tcp-only port: %s", c)
		}
	}
	// Ingress policer exists for 8443 (up cap) and 39101, not for 12099.
	if !hasCmd(cmds, "qdisc add dev eth0 handle ffff: ingress") {
		t.Error("missing ingress qdisc")
	}
	found8443, found39101, found12099 := false, false, false
	for _, c := range cmds {
		if !strings.Contains(c, "police") {
			continue
		}
		if strings.Contains(c, "dport 8443") && strings.Contains(c, "rate 131072bps") {
			found8443 = true
		}
		if strings.Contains(c, "dport 39101") && strings.Contains(c, "protocol 17") {
			found39101 = true
		}
		if strings.Contains(c, "dport 12099") {
			found12099 = true
		}
	}
	if !found8443 || !found39101 {
		t.Errorf("police filters: 8443=%v 39101=%v", found8443, found39101)
	}
	if found12099 {
		t.Error("12099 has no up cap but got a policer")
	}
	// 12099 shapes down only: it must still have an egress class.
	foundClass := false
	for _, c := range cmds {
		if strings.HasPrefix(c, "class add") && strings.Contains(c, "rate 524288bps") {
			foundClass = true
		}
	}
	if !foundClass {
		t.Error("missing 12099 egress class")
	}
}

// Equal desired sets must produce equal keys (the unchanged tick is a
// string compare), and any change must change the key.
func TestShapeKey(t *testing.T) {
	a := []portShape{{Port: 8443, TCP: true, DownBps: 100, UpBps: 50}}
	b := []portShape{{Port: 8443, TCP: true, DownBps: 100, UpBps: 50}}
	if shapeKey("eth0", a) != shapeKey("eth0", b) {
		t.Error("equal sets, different keys")
	}
	if shapeKey("eth0", a) == shapeKey("eth1", a) {
		t.Error("device not in key")
	}
	c := []portShape{{Port: 8443, TCP: true, DownBps: 101, UpBps: 50}}
	if shapeKey("eth0", a) == shapeKey("eth0", c) {
		t.Error("rate change not in key")
	}
}

// Protocol attribution per family shape: the filters must match the
// wires each engine actually listens on.
func TestSidecarShapeProtocols(t *testing.T) {
	tt := &model.Inbound{Protocol: model.TrustTunnel}
	if tcp, udp := sidecarShapeProtocols(tt); !tcp || !udp {
		t.Errorf("trusttunnel = %v/%v, want both", tcp, udp)
	}
	mieruTCP := &model.Inbound{Protocol: model.Mieru, Settings: `{"transport":"tcp"}`}
	if tcp, udp := sidecarShapeProtocols(mieruTCP); !tcp || udp {
		t.Errorf("mieru tcp = %v/%v", tcp, udp)
	}
	mieruBoth := &model.Inbound{Protocol: model.Mieru, Settings: `{"transport":"tcp+udp"}`}
	if tcp, udp := sidecarShapeProtocols(mieruBoth); !tcp || !udp {
		t.Errorf("mieru tcp+udp = %v/%v", tcp, udp)
	}
	st := &model.Inbound{Protocol: model.ShadowTLS}
	if tcp, udp := sidecarShapeProtocols(st); !tcp || udp {
		t.Errorf("shadowtls = %v/%v", tcp, udp)
	}
	quic := &model.Inbound{Protocol: model.VLESS, StreamSettings: `{"network":"quic"}`}
	if tcp, udp := sidecarShapeProtocols(quic); tcp || !udp {
		t.Errorf("quic = %v/%v", tcp, udp)
	}
	httpIb := &model.Inbound{Protocol: model.VLESS, StreamSettings: `{"network":"http"}`}
	if tcp, udp := sidecarShapeProtocols(httpIb); !tcp || udp {
		t.Errorf("http = %v/%v", tcp, udp)
	}
}

// Teardown is exactly the two qdisc deletes.
func TestShapeTeardownCommands(t *testing.T) {
	cmds := joinCmds(shapeTeardownCommands("ens5"))
	if len(cmds) != 2 || cmds[0] != "qdisc del dev ens5 root" || cmds[1] != "qdisc del dev ens5 ingress" {
		t.Errorf("teardown = %v", cmds)
	}
}
