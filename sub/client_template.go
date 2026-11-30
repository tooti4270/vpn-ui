package sub

import (
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// Per-format client templates (inbound phase 2.7) — the delivery side.
// The engine, the variable set and save-time validation live in
// web/service/client_template.go; this file resolves WHICH template a
// document renders with, builds its context from the generated entries,
// and enforces the fallback discipline.
//
// HOST PINNING — the honest semantics. Every subscription endpoint in
// this fork is subId-scoped and MIXED: one Clash / sing-box / JSON
// document aggregates entries from every inbound and every host behind
// the subscription. There is NO host-scoped delivery endpoint for these
// formats (the only per-host artefacts are the individual raw links, which
// are not documents and are not templated). A per-host document template
// therefore cannot apply to "this host's slice" of a mixed document —
// the shell is one document, not per-entry.
//
// So the pin rule is: a host's pinned template applies ONLY when the
// document is a single-host document — every generated entry came from
// that one host (tracked by hostUseTracker during generation). That is a
// real, reachable case (a subscription whose only serving inbound has
// exactly one enabled host), and it is the only case where "this delivery
// point serves a different template" is coherent. In every mixed case —
// several hosts, several inbounds, or any host-less entry — the pin is
// ignored and the GLOBAL template (or the built-in generator) rules.
// Pins are never faked onto mixed documents.

// SubURLs carries this subscription's URLs in each format, built by the
// controller (which owns the paths and the request) and handed to the
// format services so templates can reference them. Empty fields mean the
// URL could not be built or the format is disabled.
type SubURLs struct {
	Sub     string
	Json    string
	Clash   string
	Singbox string
}

// hostUseTracker records, during one document's generation, which hosts
// produced entries and whether any entry came from a host-less path
// (External Proxy / plain inbound / WireGuard). It is what makes the
// single-host pin rule above decidable. Nil-safe: unit constructions that
// call the entry builders directly never set one, and read as "no pin".
type hostUseTracker struct {
	hosts    map[int]*model.InboundHost
	hostless bool
}

func newHostUseTracker() *hostUseTracker {
	return &hostUseTracker{hosts: map[int]*model.InboundHost{}}
}

func (t *hostUseTracker) addHost(h *model.InboundHost) {
	if t == nil || h == nil {
		return
	}
	t.hosts[h.Id] = h
}

func (t *hostUseTracker) addHostless() {
	if t == nil {
		return
	}
	t.hostless = true
}

// singleHost returns the one host every entry came from, or nil when the
// document is mixed or host-less (the pin does not apply).
func (t *hostUseTracker) singleHost() *model.InboundHost {
	if t == nil || t.hostless || len(t.hosts) != 1 {
		return nil
	}
	for _, h := range t.hosts {
		return h
	}
	return nil
}

// globalClientTemplate reads the global template text for a format from
// settings. A read failure reads as "no template": delivery must degrade
// to the built-in generator, never fail, on a settings hiccup.
func (s *SubService) globalClientTemplate(format service.ClientTemplateFormat) string {
	var (
		text string
		err  error
	)
	switch format {
	case service.ClientTemplateClash:
		text, err = s.settingService.GetSubClashTemplate()
	case service.ClientTemplateSingbox:
		text, err = s.settingService.GetSubSingboxTemplate()
	case service.ClientTemplateJSON:
		text, err = s.settingService.GetSubJsonTemplate()
	}
	if err != nil {
		logger.Warning("sub: reading", format, "client template failed, using built-in generator:", err)
		return ""
	}
	return text
}

// hostPinnedTemplate returns a host's pinned template text for a format.
func hostPinnedTemplate(h *model.InboundHost, format service.ClientTemplateFormat) string {
	if h == nil {
		return ""
	}
	switch format {
	case service.ClientTemplateClash:
		return h.ClashTemplate
	case service.ClientTemplateSingbox:
		return h.SingboxTemplate
	case service.ClientTemplateJSON:
		return h.JsonTemplate
	}
	return ""
}

// effectiveClientTemplate resolves the template text for one document:
// the single-host pin when the tracker proves a single-host document and
// that host pins a non-empty template for the format; otherwise the
// global template. "" means the built-in generator.
func (s *SubService) effectiveClientTemplate(format service.ClientTemplateFormat, tracker *hostUseTracker) string {
	if h := tracker.singleHost(); h != nil {
		if pin := hostPinnedTemplate(h, format); strings.TrimSpace(pin) != "" {
			return pin
		}
	}
	return s.globalClientTemplate(format)
}

// renderClientTemplate renders the effective template for a document, or
// returns builtin unchanged when no template applies. FALLBACK DISCIPLINE:
// any render error at request time (a value corrupted by a direct DB
// edit, a context the template cannot survive) is logged and the built-in
// document is served — a template can never break a subscription.
func (s *SubService) renderClientTemplate(format service.ClientTemplateFormat, tracker *hostUseTracker, ctx service.ClientTemplateContext, builtin string) string {
	text := s.effectiveClientTemplate(format, tracker)
	if strings.TrimSpace(text) == "" {
		return builtin
	}
	out, err := service.RenderClientTemplate(format, text, ctx)
	if err != nil {
		logger.Error("sub:", format, "client template render failed, serving built-in output:", err)
		return builtin
	}
	return out
}

// templateContext builds the shared identity/traffic part of the template
// context from the folded usage figures — the same figures the
// Subscription-Userinfo header carries, so a template can never disagree
// with the header about quota or expiry.
func (s *SubService) templateContext(subId, host, email, remark string, traffic xray.ClientTraffic) service.ClientTemplateContext {
	used := traffic.Up + traffic.Down
	remaining := int64(0)
	if traffic.Total > used {
		remaining = traffic.Total - used
	}
	return service.ClientTemplateContext{
		Email:      email,
		Remark:     remark,
		SubID:      subId,
		Host:       host,
		Up:         traffic.Up,
		Down:       traffic.Down,
		Total:      traffic.Total,
		Used:       used,
		Remaining:  remaining,
		Expire:     traffic.ExpiryTime / 1000,
		ExpireMs:   traffic.ExpiryTime,
		SubURL:     s.subURLs.Sub,
		ClashURL:   s.subURLs.Clash,
		SingboxURL: s.subURLs.Singbox,
		JsonURL:    s.subURLs.Json,
	}
}

// BuildSingboxURL builds this subscription's sing-box URL the way
// BuildURLs builds the other formats (configured URI first, then the
// request-derived base). BuildURLs predates the sing-box format and does
// not return it; the client-template context needs all four.
func (s *SubService) BuildSingboxURL(scheme, hostWithPort, singboxPath, subId string) string {
	if subId == "" {
		return ""
	}
	configured, _ := s.settingService.GetSubSingboxURI()
	var baseScheme, baseHostWithPort string
	if configured == "" {
		baseScheme, baseHostWithPort = s.getBaseSchemeAndHost(scheme, hostWithPort)
	}
	return s.buildSingleURL(configured, baseScheme, baseHostWithPort, singboxPath, subId)
}
