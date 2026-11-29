package xray

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"

	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy/trojan"
)

// The MASQUE account is hand-encoded for the same reason as anytls/tuic/
// naive (see forkAccount): the panel does not link the core that carries
// the type. MASQUE's differs from the other three in where the truth came
// from: it is a STOCK-core protocol, and its package, message and field
// number were read out of the bundled binary itself (Xray 26.11.9) — the
// FileDescriptorProto embedded in the binary for proxy/masque/config.proto
// declares package xray.proxy.masque, message Account, field 1 "password"
// (string). The encoding test below pins the wire shape against protobuf's
// own output for a same-shaped message; the descriptor test after it pins
// the number against the core's generated tags whenever the submodule is
// checked out, exactly like TestNaiveAccountFieldNumbersMatchTheCore.
func TestMasqueAccountEncodingMatchesProtobuf(t *testing.T) {
	for _, pass := range []string{"s3cret", "", "p@ss:w/rd with spaces"} {
		want := serial.ToTypedMessage(&trojan.Account{Password: pass})
		got := forkAccount(masqueAccountType,
			protoStringField{masqueAccountPasswordField, pass},
		)
		if !bytes.Equal(got.Value, want.Value) {
			t.Errorf("masque account for %q = %x, trojan-shaped protobuf produces %x", pass, got.Value, want.Value)
		}
		if got.Type != "xray.proxy.masque.Account" {
			t.Errorf("type URL = %q, want xray.proxy.masque.Account", got.Type)
		}
	}
}

func TestMasqueAccountFieldNumbersMatchTheCore(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "third_party", "Xray-core", "proxy", "masque", "config.pb.go"))
	if err != nil {
		t.Skip("core submodule not checked out:", err)
	}

	fieldRe := regexp.MustCompile(`protobuf:"bytes,(\d+),opt,name=(\w+),proto3"`)
	core := map[string]int{}
	for _, m := range fieldRe.FindAllStringSubmatch(string(src), -1) {
		n, err := strconv.Atoi(m[1])
		if err != nil {
			t.Fatalf("unparseable field number %q", m[1])
		}
		core[m[2]] = n
	}
	if len(core) == 0 {
		t.Fatal("parsed no protobuf field tags out of the core's masque config.pb.go")
	}

	got, ok := core["password"]
	if !ok {
		t.Fatalf("the core's masque Account has no \"password\" field; the panel encodes one at %d", masqueAccountPasswordField)
	}
	if got != masqueAccountPasswordField {
		t.Errorf("core has masque Account.password at field %d, the panel encodes it at %d", got, masqueAccountPasswordField)
	}
}
