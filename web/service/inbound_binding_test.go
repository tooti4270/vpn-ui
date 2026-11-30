package service

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
)

// Per-inbound outbound binding (2.8): the binding is a routing rule in
// the Xray template, written and read back through the service. These
// tests pin the round trip and the two safety properties: an unbound
// save leaves the stored config byte-identical, and a shared multi-tag
// rule (the node-proxy shape) is never claimed as a binding.

const bindingTemplate = `{"log":{"loglevel":"warning"},"inbounds":[],"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"warp","protocol":"socks","settings":{}}],"routing":{"domainStrategy":"AsIs","rules":[{"type":"field","inboundTag":["inbound-100","inbound-200"],"outboundTag":"node-proxy"},{"type":"field","domain":["geosite:cn"],"outboundTag":"direct"}]}}`

func bindingSvc(t *testing.T) *InboundBindingService {
	t.Helper()
	if err := database.InitDB(filepath.Join(t.TempDir(), "test.db")); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	svc := &InboundBindingService{}
	xs := &XraySettingService{}
	if err := xs.SaveXraySetting(bindingTemplate); err != nil {
		t.Fatalf("seed template: %v", err)
	}
	return svc
}

func TestBindingRoundTripThroughService(t *testing.T) {
	svc := bindingSvc(t)

	if got, err := svc.BindingFor("inbound-443"); err != nil || got != "" {
		t.Fatalf("unbound inbound: got %q err %v", got, err)
	}
	if err := svc.SetBinding("inbound-443", "warp"); err != nil {
		t.Fatalf("SetBinding: %v", err)
	}
	if got, err := svc.BindingFor("inbound-443"); err != nil || got != "warp" {
		t.Fatalf("after set: got %q err %v", got, err)
	}
	// The rule is FIRST: routing is first-match and the binding must win.
	stored, _ := (&SettingService{}).GetXrayConfigTemplate()
	idx := strings.Index(stored, `"inbound-443"`)
	domainIdx := strings.Index(stored, "geosite:cn")
	if idx < 0 || domainIdx < 0 || idx > domainIdx {
		t.Fatalf("binding rule not prepended in stored template: %s", stored)
	}
	// Changing the binding replaces, never duplicates.
	if err := svc.SetBinding("inbound-443", "direct"); err != nil {
		t.Fatalf("SetBinding replace: %v", err)
	}
	all, err := svc.AllBindings()
	if err != nil || len(all) != 1 || all["inbound-443"] != "direct" {
		t.Fatalf("after replace: %v err %v", all, err)
	}
	// Removing returns to default.
	if err := svc.SetBinding("inbound-443", ""); err != nil {
		t.Fatalf("SetBinding remove: %v", err)
	}
	if got, _ := svc.BindingFor("inbound-443"); got != "" {
		t.Fatalf("after remove: got %q", got)
	}
}

func TestBindingRejectsUnknownOutbound(t *testing.T) {
	svc := bindingSvc(t)
	if err := svc.SetBinding("inbound-443", "no-such-outbound"); err == nil {
		t.Fatal("binding to an outbound the template does not carry was accepted")
	}
}

func TestBindingLeavesSharedRulesAndUnboundConfigAlone(t *testing.T) {
	svc := bindingSvc(t)
	// The multi-tag node-proxy-shaped rule is not a binding for either tag.
	all, err := svc.AllBindings()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 0 {
		t.Fatalf("shared rule claimed as binding: %v", all)
	}
	// Removing a binding that does not exist must not rewrite the config.
	before, _ := (&SettingService{}).GetXrayConfigTemplate()
	if err := svc.SetBinding("inbound-999", ""); err != nil {
		t.Fatal(err)
	}
	after, _ := (&SettingService{}).GetXrayConfigTemplate()
	if before != after {
		t.Fatal("no-op binding removal rewrote the stored template")
	}
	// ApplyBinding on a template without the tag, clearing, is identity.
	out, err := ApplyBinding(bindingTemplate, "inbound-999", "")
	if err != nil || out != bindingTemplate {
		t.Fatalf("ApplyBinding identity broken: err %v changed %v", err, out != bindingTemplate)
	}
}

func TestBindingRenameFollowsInboundTag(t *testing.T) {
	svc := bindingSvc(t)
	if err := svc.SetBinding("inbound-443", "warp"); err != nil {
		t.Fatal(err)
	}
	if err := svc.RenameBinding("inbound-443", "inbound-8443"); err != nil {
		t.Fatal(err)
	}
	if got, _ := svc.BindingFor("inbound-443"); got != "" {
		t.Fatalf("old tag still bound: %q", got)
	}
	if got, _ := svc.BindingFor("inbound-8443"); got != "warp" {
		t.Fatalf("new tag not bound: %q", got)
	}
	// Renaming an unbound tag is a no-op, not an error.
	if err := svc.RenameBinding("inbound-1", "inbound-2"); err != nil {
		t.Fatal(err)
	}
}

func TestBindingSurvivesInboundUpdateShape(t *testing.T) {
	// The controller's update path is: rename (tag rebuild) then apply the
	// posted value. Simulate its net effect at the service layer: a save
	// that posts the SAME binding the inbound already has must leave
	// exactly one rule, still first.
	svc := bindingSvc(t)
	if err := svc.SetBinding("inbound-443", "warp"); err != nil {
		t.Fatal(err)
	}
	if err := svc.SetBinding("inbound-443", "warp"); err != nil {
		t.Fatal(err)
	}
	all, _ := svc.AllBindings()
	if len(all) != 1 {
		t.Fatalf("re-saving the same binding duplicated it: %v", all)
	}
	tags, err := svc.OutboundTags()
	if err != nil || len(tags) != 2 || tags[0] != "direct" || tags[1] != "warp" {
		t.Fatalf("outbound tags: %v err %v", tags, err)
	}
}
