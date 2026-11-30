package sub

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/op/go-logging"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Client templates (2.7) end-to-end: a set template wraps the generated
// entries, clearing it restores the built-in output byte-for-byte, a
// corrupt stored value falls back to the built-in, and a host pin applies
// only to single-host documents.

var clientTemplateLoggerOnce sync.Once

// The fallback path logs through the panel logger, which is nil until
// initialized (the subService_accounts_test.go pattern).
func initClientTemplateLogger() {
	clientTemplateLoggerOnce.Do(func() { logger.InitLogger(logging.ERROR) })
}

func setSetting(t *testing.T, key, value string) {
	t.Helper()
	if err := database.GetDB().Create(&model.Setting{Key: key, Value: value}).Error; err != nil {
		t.Fatalf("set setting %s: %v", key, err)
	}
	t.Cleanup(func() {
		database.GetDB().Where("key = ?", key).Delete(&model.Setting{})
	})
}

const clashMarkerTemplate = "# MARKER {{ .Email }} used={{ .Used }} url={{ .ClashURL }}\nproxies:\n{{ indent 2 .Proxies }}\nproxy-groups:\n{{ indent 2 .ProxyGroups }}\nrules:\n{{ indent 2 .Rules }}\n"

func TestClashClientTemplateWrapsAndClears(t *testing.T) {
	initClientTemplateLogger()
	hostTestInbound(t, hostTestStream)
	svc := NewSubClashService(hostTestService())
	builtin, _, err := svc.GetClash("sub1", "panel.example")
	if err != nil || builtin == "" {
		t.Fatalf("built-in GetClash: %q err=%v", builtin, err)
	}

	setSetting(t, "subClashTemplate", clashMarkerTemplate)
	out, _, err := svc.GetClashFor("sub1", "panel.example", SubURLs{Clash: "https://panel.example/clash/sub1"})
	if err != nil || out == "" {
		t.Fatalf("templated GetClash: err=%v", err)
	}
	for _, want := range []string{"# MARKER u@test", "url=https://panel.example/clash/sub1", "panel.example", "8443"} {
		if !strings.Contains(out, want) {
			t.Fatalf("templated clash output missing %q:\n%s", want, out)
		}
	}
	if out == builtin {
		t.Fatal("templated output equals built-in; template did not apply")
	}

	// Clearing the setting (row deleted by cleanup of a second test phase:
	// emulate by deleting now and re-adding cleanup-safe) restores the
	// built-in byte-for-byte.
	if err := database.GetDB().Where("key = ?", "subClashTemplate").Delete(&model.Setting{}).Error; err != nil {
		t.Fatal(err)
	}
	again, _, err := svc.GetClash("sub1", "panel.example")
	if err != nil {
		t.Fatal(err)
	}
	if again != builtin {
		t.Fatalf("cleared template did not restore built-in:\n got=%q\nwant=%q", again, builtin)
	}
}

func TestClashClientTemplateCorruptStoredFallsBack(t *testing.T) {
	initClientTemplateLogger()
	hostTestInbound(t, hostTestStream)
	svc := NewSubClashService(hostTestService())
	builtin, _, err := svc.GetClash("sub1", "panel.example")
	if err != nil || builtin == "" {
		t.Fatalf("built-in GetClash: err=%v", err)
	}
	// Stored directly, bypassing save-time validation (a DB edit).
	setSetting(t, "subClashTemplate", "{{ .BogusField }}")
	out, _, err := svc.GetClash("sub1", "panel.example")
	if err != nil {
		t.Fatal(err)
	}
	if out != builtin {
		t.Fatalf("corrupt template did not fall back to built-in:\n got=%q\nwant=%q", out, builtin)
	}
	// Also a template that renders invalid YAML at request time.
	if err := database.GetDB().Model(&model.Setting{}).Where("key = ?", "subClashTemplate").
		Update("value", "x: [unclosed").Error; err != nil {
		t.Fatal(err)
	}
	out, _, _ = svc.GetClash("sub1", "panel.example")
	if out != builtin {
		t.Fatalf("invalid-output template did not fall back:\n got=%q\nwant=%q", out, builtin)
	}
}

func TestSingboxAndJsonClientTemplates(t *testing.T) {
	initClientTemplateLogger()
	hostTestInbound(t, hostTestStream)

	setSetting(t, "subSingboxTemplate", `{"log":{"level":"warn"},"outbounds":{{ .Outbounds }},"route":{"final":"proxy"},"marker":"SB-{{ .Email }}"}`)
	sbSvc := NewSubSingboxService(hostTestService())
	out, _, err := sbSvc.GetSingbox("sub1", "panel.example")
	if err != nil || out == "" {
		t.Fatalf("GetSingbox: err=%v", err)
	}
	if !strings.Contains(out, `"SB-u@test"`) || !strings.Contains(out, `"vless"`) {
		t.Fatalf("sing-box template did not wrap generated outbounds:\n%s", out)
	}
	parseSingbox(t, out)

	setSetting(t, "subJsonTemplate", `{"wrapped":{{ .Configs }},"marker":"JS-{{ .Email }}"}`)
	jsonSvc := NewSubJsonService("", "", "", "", hostTestService())
	jout, _, err := jsonSvc.GetJson("sub1", "panel.example")
	if err != nil || jout == "" {
		t.Fatalf("GetJson: err=%v", err)
	}
	if !strings.Contains(jout, `"JS-u@test"`) || !strings.Contains(jout, `"vless"`) {
		t.Fatalf("json template did not wrap generated configs:\n%s", jout)
	}
	var wrapped map[string]any
	if err := json.Unmarshal([]byte(jout), &wrapped); err != nil {
		t.Fatalf("templated json output invalid: %v", err)
	}
}

func TestHostPinAppliesOnlyToSingleHostDocuments(t *testing.T) {
	initClientTemplateLogger()
	ib := hostTestInbound(t, hostTestStream)
	pin := "# PINNED {{ .Email }}\nproxies:\n{{ indent 2 .Proxies }}\nproxy-groups:\n{{ indent 2 .ProxyGroups }}\nrules:\n{{ indent 2 .Rules }}\n"
	addHost(t, &model.InboundHost{
		InboundId: ib.Id, Remark: "CDN", Address: "cdn.example", Port: 443,
		Enable: true, Kind: "standard", ClashTemplate: pin,
	})
	svc := NewSubClashService(hostTestService())
	out, _, err := svc.GetClash("sub1", "panel.example")
	if err != nil || out == "" {
		t.Fatalf("GetClash single host: err=%v", err)
	}
	if !strings.Contains(out, "# PINNED u@test") {
		t.Fatalf("host pin did not apply to a single-host document:\n%s", out)
	}

	// A second enabled host makes the document mixed: the pin must NOT
	// apply, and with no global template the built-in generator rules.
	addHost(t, &model.InboundHost{
		InboundId: ib.Id, Remark: "DIRECT", Address: "direct.example", Port: 8443,
		Enable: true, Kind: "standard",
	})
	out, _, err = svc.GetClash("sub1", "panel.example")
	if err != nil || out == "" {
		t.Fatalf("GetClash mixed: err=%v", err)
	}
	if strings.Contains(out, "PINNED") {
		t.Fatalf("host pin leaked into a mixed document:\n%s", out)
	}
	if !strings.Contains(out, "cdn.example") || !strings.Contains(out, "direct.example") {
		t.Fatalf("mixed built-in output missing hosts:\n%s", out)
	}
}

func TestHostPinBeatsGlobalInSingleHostDocument(t *testing.T) {
	initClientTemplateLogger()
	ib := hostTestInbound(t, hostTestStream)
	setSetting(t, "subClashTemplate", clashMarkerTemplate)
	addHost(t, &model.InboundHost{
		InboundId: ib.Id, Remark: "CDN", Address: "cdn.example", Port: 443,
		Enable: true, Kind: "standard",
		ClashTemplate: "# PINNED\nproxies:\n{{ indent 2 .Proxies }}\nproxy-groups:\n{{ indent 2 .ProxyGroups }}\nrules:\n{{ indent 2 .Rules }}\n",
	})
	svc := NewSubClashService(hostTestService())
	out, _, err := svc.GetClash("sub1", "panel.example")
	if err != nil || out == "" {
		t.Fatalf("GetClash: err=%v", err)
	}
	if !strings.Contains(out, "# PINNED") || strings.Contains(out, "MARKER") {
		t.Fatalf("pin did not win over global in single-host document:\n%s", out)
	}
}
