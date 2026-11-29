package service

import (
	"encoding/json"
	"sort"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/common"
)

// Per-inbound outbound binding ("Exit via", inbound phase 2.8).
//
// A binding is NOT a column and NOT a new store. It is DERIVED state: a
// tag-based routing rule in the Xray template config
// ({"type":"field","inboundTag":[<inbound tag>],"outboundTag":<tag>}),
// read back from the template's routing rules and written through the
// exact path every other template change takes —
// XraySettingService.SaveXraySetting, with its validation and geo checks.
// The template is the one document both renders start from (the local
// core's GetXrayConfig and every node's GetNodeXrayConfig), so a binding
// written here reaches the node an inbound sits on with no second store
// to keep in sync; the rule is inert on any box that does not run that
// inbound tag. The one asymmetry is the outbound LIST: it is the
// template's own outbounds, which both renders share. Outbounds the panel
// synthesizes only for the local core (SSH/VPN tunnel egress) cannot be
// offered, because a node render would not contain them; "node-proxy"
// conversely exists only on node renders and is managed by the node's own
// proxy switch, so it is not offered either.
//
// A rule counts as THE binding for a tag only when its inboundTag is
// exactly [tag]: a rule naming several inbound tags (the node-proxy rule
// is one) is a shared rule, not this inbound's binding, and is never
// claimed or rewritten here.

type InboundBindingService struct{}

// ruleIsBindingFor reports whether a decoded routing rule is a per-inbound
// binding rule for tag: a field rule whose inboundTag is exactly [tag].
func ruleIsBindingFor(rule map[string]any, tag string) bool {
	tags, ok := rule["inboundTag"].([]any)
	if !ok || len(tags) != 1 {
		return false
	}
	s, _ := tags[0].(string)
	return s == tag
}

// BindingsFromTemplate reads every per-inbound binding out of a template
// config: inbound tag -> outbound tag. First matching rule wins, because
// that is the rule Xray itself honours.
func BindingsFromTemplate(template string) (map[string]string, error) {
	out := map[string]string{}
	if template == "" {
		return out, nil
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(template), &doc); err != nil {
		return nil, common.NewError("xray template config invalid:", err)
	}
	routing, _ := doc["routing"].(map[string]any)
	rules, _ := routing["rules"].([]any)
	for _, raw := range rules {
		rule, _ := raw.(map[string]any)
		if rule == nil {
			continue
		}
		tags, ok := rule["inboundTag"].([]any)
		if !ok || len(tags) != 1 {
			continue
		}
		tag, _ := tags[0].(string)
		outbound, _ := rule["outboundTag"].(string)
		if tag == "" || outbound == "" {
			continue
		}
		if _, seen := out[tag]; !seen {
			out[tag] = outbound
		}
	}
	return out, nil
}

// TemplateOutboundTags lists the tags of the outbounds a template config
// carries, in config order — the choices the "Exit via" picker offers.
func TemplateOutboundTags(template string) ([]string, error) {
	if template == "" {
		return nil, nil
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(template), &doc); err != nil {
		return nil, common.NewError("xray template config invalid:", err)
	}
	raw, _ := doc["outbounds"].([]any)
	tags := make([]string, 0, len(raw))
	for _, item := range raw {
		ob, _ := item.(map[string]any)
		if tag, _ := ob["tag"].(string); tag != "" {
			tags = append(tags, tag)
		}
	}
	return tags, nil
}

// ApplyBinding returns the template with tag's binding set to outboundTag
// ("" removes it). Existing binding rules for the tag are dropped and the
// new rule is PREPENDED: routing is first-match, and a binding the
// operator just set must win over a broader rule further down that would
// otherwise swallow the inbound's traffic first. When nothing changes,
// the input is returned byte-for-byte, so "no binding, saved as no
// binding" leaves the stored config untouched.
func ApplyBinding(template, tag, outboundTag string) (string, error) {
	if tag == "" {
		return template, common.NewError("inbound binding: empty inbound tag")
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(template), &doc); err != nil {
		return template, common.NewError("xray template config invalid:", err)
	}
	routing, _ := doc["routing"].(map[string]any)
	if routing == nil {
		routing = map[string]any{}
		doc["routing"] = routing
	}
	rules, _ := routing["rules"].([]any)
	kept := make([]any, 0, len(rules))
	changed := false
	for _, raw := range rules {
		if rule, _ := raw.(map[string]any); rule != nil && ruleIsBindingFor(rule, tag) {
			if current, _ := rule["outboundTag"].(string); current != outboundTag {
				changed = true
			}
			continue
		}
		kept = append(kept, raw)
	}
	if outboundTag == "" && !changed {
		return template, nil
	}
	if outboundTag != "" {
		// Even when an identical rule existed, it is re-prepended below;
		// that is only a change if it was not already the first rule.
		if !changed && len(rules) > 0 {
			if first, _ := rules[0].(map[string]any); first != nil && ruleIsBindingFor(first, tag) {
				return template, nil
			}
		}
		rule := map[string]any{
			"type":        "field",
			"inboundTag":  []any{tag},
			"outboundTag": outboundTag,
		}
		kept = append([]any{rule}, kept...)
	}
	routing["rules"] = kept
	out, err := json.Marshal(doc)
	if err != nil {
		return template, err
	}
	return string(out), nil
}

// OutboundTags is the picker's choice list for the stored template.
func (s *InboundBindingService) OutboundTags() ([]string, error) {
	template, err := (&SettingService{}).GetXrayConfigTemplate()
	if err != nil {
		return nil, err
	}
	return TemplateOutboundTags(template)
}

// AllBindings reads every binding out of the stored template.
func (s *InboundBindingService) AllBindings() (map[string]string, error) {
	template, err := (&SettingService{}).GetXrayConfigTemplate()
	if err != nil {
		return nil, err
	}
	return BindingsFromTemplate(template)
}

// BindingFor reads one inbound's binding ("" = default routing).
func (s *InboundBindingService) BindingFor(tag string) (string, error) {
	all, err := s.AllBindings()
	if err != nil {
		return "", err
	}
	return all[tag], nil
}

// SetBinding writes (or, for "", removes) tag's binding through
// SaveXraySetting — the same validation/geo/store path the Xray Settings
// page uses. A non-empty outboundTag must name an outbound the template
// actually carries: a rule pointing at a tag no render contains would
// silently route nowhere.
func (s *InboundBindingService) SetBinding(tag, outboundTag string) error {
	ss := &SettingService{}
	template, err := ss.GetXrayConfigTemplate()
	if err != nil {
		return err
	}
	if outboundTag != "" {
		tags, err := TemplateOutboundTags(template)
		if err != nil {
			return err
		}
		found := false
		for _, t := range tags {
			if t == outboundTag {
				found = true
				break
			}
		}
		if !found {
			return common.NewErrorf("inbound binding: outbound %q is not in the Xray config", outboundTag)
		}
	}
	updated, err := ApplyBinding(template, tag, outboundTag)
	if err != nil {
		return err
	}
	if updated == template {
		return nil
	}
	return (&XraySettingService{}).SaveXraySetting(updated)
}

// RenameBinding moves a binding from an old inbound tag to the new one an
// inbound update rebuilt (tags are derived from listen+port, so an edit
// that changes either renames the tag under its binding). No binding on
// the old tag is a no-op.
func (s *InboundBindingService) RenameBinding(oldTag, newTag string) error {
	if oldTag == "" || newTag == "" || oldTag == newTag {
		return nil
	}
	current, err := s.BindingFor(oldTag)
	if err != nil {
		return err
	}
	if current == "" {
		return nil
	}
	if err := s.SetBinding(oldTag, ""); err != nil {
		return err
	}
	return s.SetBinding(newTag, current)
}

// SortedBindingTags is a small test/debug helper: the bound inbound tags.
func SortedBindingTags(bindings map[string]string) []string {
	tags := make([]string, 0, len(bindings))
	for tag := range bindings {
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	return tags
}

// FillOutboundBindings stamps OutboundBinding onto a batch of inbounds
// (list badge + the edit form's starting value). Best-effort like
// FillHostCounts: a failed read leaves "", which reads as "default".
func FillOutboundBindings(inbounds []*model.Inbound) {
	if len(inbounds) == 0 {
		return
	}
	var svc InboundBindingService
	bindings, err := svc.AllBindings()
	if err != nil {
		logger.Warning("reading inbound outbound bindings for the list:", err)
		return
	}
	for _, ib := range inbounds {
		ib.OutboundBinding = bindings[ib.Tag]
	}
}
