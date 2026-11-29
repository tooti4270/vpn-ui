package service

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"text/template"

	yaml "github.com/goccy/go-yaml"
)

// Per-format client templates (inbound phase 2.7, PasarGuard ClientTemplate
// model, leaner shape).
//
// PasarGuard keeps a named template LIBRARY (a table of named templates per
// type, one marked default, hosts referencing a template by id). This fork
// takes the leaner shape that covers the same use: exactly ONE template text
// per format, stored as a setting (subClashTemplate / subSingboxTemplate /
// subJsonTemplate), plus an OPTIONAL per-format template text pinned on an
// InboundHost. There is no library and no naming because the panel has
// exactly one global document per format to customise; a library would add
// CRUD, ids and a default-flag for a choice no screen ever presents more
// than one candidate for. If a second global variant is ever needed, the
// setting value is the migration point.
//
// A template is a Go text/template that renders the WHOLE subscription
// document. It never generates entries: the panel's existing generators
// (hosts, rotation, remark templates, per-host client settings, multi-node
// fan-out) produce the per-client entries exactly as before, and the
// template receives them as pre-rendered fragments (see
// ClientTemplateContext) to wrap in its own shell — extra proxy-groups,
// rules, DNS blocks, routing, comments, branding. An empty template means
// the built-in generator, byte-identical.
//
// Validation happens TWICE, deliberately:
//   - at SAVE (ValidateClientTemplate, called from UpdateAllSetting and
//     from the host write path): the template is rendered against a sample
//     context and the output must parse for its format, or the save is
//     rejected and nothing broken is stored;
//   - at REQUEST time (RenderClientTemplate re-checks the rendered output):
//     a value corrupted by a direct DB edit, or a context change that makes
//     a once-valid template render invalid output, falls back to the
//     built-in document in the sub package. A template must never break a
//     subscription.

// ClientTemplateFormat names one templatable subscription format.
type ClientTemplateFormat string

const (
	ClientTemplateClash   ClientTemplateFormat = "clash"
	ClientTemplateSingbox ClientTemplateFormat = "singbox"
	ClientTemplateJSON    ClientTemplateFormat = "json"
)

// maxClientTemplateBytes caps a stored template. Subscription documents are
// kilobytes; 256 KiB is generous headroom and keeps a paste mistake (or a
// binary blob) out of the settings table.
const maxClientTemplateBytes = 256 * 1024

// ClientTemplateContext is the documented variable set every client
// template renders against. The identity/traffic fields are the same for
// all three formats; the fragment fields are format-specific (the others
// are empty for a format they do not belong to).
//
//	{{ .Email }}        account email behind the subscription
//	{{ .Remark }}       remark of the first generated entry
//	{{ .SubID }}        subscription id
//	{{ .Host }}         request host the document was generated for
//	{{ .Up }} {{ .Down }} {{ .Total }}   traffic bytes (Subscription-Userinfo figures)
//	{{ .Used }}         Up + Down
//	{{ .Remaining }}    Total - Used, floored at 0 (0 also when unlimited)
//	{{ .Expire }}       expiry as unix SECONDS (0 = never)
//	{{ .ExpireMs }}     expiry as unix milliseconds, as stored
//	{{ .SubURL }} {{ .ClashURL }} {{ .SingboxURL }} {{ .JsonURL }}
//	                    this subscription's URLs in each format ("" when the
//	                    format is disabled or no URL could be built)
//
// Clash fragments (YAML text, list items at column 0 — use indent):
//
//	{{ .Proxies }}      the generated proxies as a YAML list
//	{{ .ProxyGroups }}  the built-in proxy-groups as a YAML list
//	{{ .Rules }}        the built-in rules as a YAML list
//	{{ .ProxyNames }}   []string of proxy names (range over it)
//
// sing-box fragments (JSON text):
//
//	{{ .Outbounds }}      full generated outbounds array (selector, urltest,
//	                      proxies, direct) — the built-in "outbounds" value
//	{{ .ProxyOutbounds }} only the per-entry proxy outbounds array
//
// Xray-JSON fragments (JSON text):
//
//	{{ .Configs }}   the built-in document verbatim: ONE config object, or
//	                 an array of config objects when the subscription spans
//	                 several entries (exactly what the built-in serves)
//	{{ .Config }}    the first (usually only) config object
//
//	{{ .Entries }}   per-format alias of the main fragment: Proxies (clash),
//	                 ProxyOutbounds (sing-box), Configs (json).
//
// Functions: {{ indent 2 .Proxies }} indents every line of a fragment by N
// spaces; {{ json .ProxyNames }} renders a value as compact JSON.
type ClientTemplateContext struct {
	Email     string
	Remark    string
	SubID     string
	Host      string
	Up        int64
	Down      int64
	Total     int64
	Used      int64
	Remaining int64
	Expire    int64
	ExpireMs  int64

	SubURL     string
	ClashURL   string
	SingboxURL string
	JsonURL    string

	// Clash fragments.
	Proxies     string
	ProxyGroups string
	Rules       string
	ProxyNames  []string

	// sing-box fragments.
	Outbounds      string
	ProxyOutbounds string

	// Xray-JSON fragments.
	Configs string
	Config  string

	// Entries aliases the format's main generated fragment.
	Entries string
}

func clientTemplateFuncs() template.FuncMap {
	return template.FuncMap{
		"indent": func(spaces int, s string) string {
			if spaces <= 0 || s == "" {
				return s
			}
			pad := strings.Repeat(" ", spaces)
			lines := strings.Split(s, "\n")
			for i, line := range lines {
				if line != "" {
					lines[i] = pad + line
				}
			}
			return strings.Join(lines, "\n")
		},
		"json": func(v any) (string, error) {
			b, err := json.Marshal(v)
			if err != nil {
				return "", err
			}
			return string(b), nil
		},
	}
}

// RenderClientTemplate renders one template against ctx and verifies the
// output parses for its format. Any failure — parse, execution, or an
// unparseable document — is an error; the caller (sub package) falls back
// to the built-in document on it.
func RenderClientTemplate(format ClientTemplateFormat, text string, ctx ClientTemplateContext) (string, error) {
	if len(text) > maxClientTemplateBytes {
		return "", fmt.Errorf("client template: %d bytes exceeds the %d byte limit", len(text), maxClientTemplateBytes)
	}
	tmpl, err := template.New(string(format)).Funcs(clientTemplateFuncs()).Option("missingkey=error").Parse(text)
	if err != nil {
		return "", fmt.Errorf("client template (%s): %w", format, err)
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, ctx); err != nil {
		return "", fmt.Errorf("client template (%s): %w", format, err)
	}
	out := buf.String()
	if err := validateClientTemplateOutput(format, out); err != nil {
		return "", err
	}
	return out, nil
}

// validateClientTemplateOutput checks a rendered document parses for its
// format: a YAML mapping for Clash, JSON (object or array) for sing-box
// and Xray-JSON.
func validateClientTemplateOutput(format ClientTemplateFormat, out string) error {
	if strings.TrimSpace(out) == "" {
		return fmt.Errorf("client template (%s): rendered output is empty", format)
	}
	switch format {
	case ClientTemplateClash:
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
			return fmt.Errorf("client template (clash): rendered output is not valid YAML: %w", err)
		}
		if doc == nil {
			return fmt.Errorf("client template (clash): rendered output is not a YAML mapping")
		}
		return nil
	case ClientTemplateSingbox, ClientTemplateJSON:
		var doc any
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			return fmt.Errorf("client template (%s): rendered output is not valid JSON: %w", format, err)
		}
		switch doc.(type) {
		case map[string]any, []any:
			return nil
		}
		return fmt.Errorf("client template (%s): rendered output must be a JSON object or array", format)
	default:
		return fmt.Errorf("client template: unknown format %q", format)
	}
}

// SampleClientTemplateContext is the dummy context save-time validation
// renders against: one plausible entry per format, marker identity and
// traffic figures, so a template that cannot survive a real document's
// fragments is rejected before it is stored.
func SampleClientTemplateContext(format ClientTemplateFormat) ClientTemplateContext {
	ctx := ClientTemplateContext{
		Email:      "sample@example.com",
		Remark:     "SAMPLE",
		SubID:      "sample-sub-id",
		Host:       "panel.example",
		Up:         1024,
		Down:       2048,
		Total:      10737418240,
		Expire:     1893456000,
		ExpireMs:   1893456000000,
		SubURL:     "https://panel.example/sub/sample-sub-id",
		ClashURL:   "https://panel.example/clash/sample-sub-id",
		SingboxURL: "https://panel.example/singbox/sample-sub-id",
		JsonURL:    "https://panel.example/json/sample-sub-id",
	}
	ctx.Used = ctx.Up + ctx.Down
	ctx.Remaining = ctx.Total - ctx.Used
	switch format {
	case ClientTemplateClash:
		ctx.Proxies = "- name: SAMPLE\n  type: vless\n  server: panel.example\n  port: 8443\n  udp: true\n  uuid: 11111111-1111-1111-1111-111111111111"
		ctx.ProxyGroups = "- name: PROXY\n  type: select\n  proxies:\n    - SAMPLE\n    - DIRECT"
		ctx.Rules = "- MATCH,PROXY"
		ctx.ProxyNames = []string{"SAMPLE"}
		ctx.Entries = ctx.Proxies
	case ClientTemplateSingbox:
		proxy := `{"type":"vless","tag":"SAMPLE","server":"panel.example","server_port":8443,"uuid":"11111111-1111-1111-1111-111111111111"}`
		ctx.ProxyOutbounds = "[" + proxy + "]"
		ctx.Outbounds = `[{"type":"selector","tag":"proxy","outbounds":["SAMPLE","direct"],"default":"SAMPLE"},` + proxy + `,{"type":"direct","tag":"direct"}]`
		ctx.Entries = ctx.ProxyOutbounds
	case ClientTemplateJSON:
		cfg := `{"remarks":"SAMPLE","outbounds":[{"protocol":"vless","tag":"proxy","settings":{"vnext":[{"address":"panel.example","port":8443,"users":[{"id":"11111111-1111-1111-1111-111111111111","email":"sample@example.com"}]}]}}]}`
		ctx.Configs = cfg
		ctx.Config = cfg
		ctx.Entries = cfg
	}
	return ctx
}

// ValidateClientTemplate is the save-time gate: empty is always valid (it
// means the built-in generator); a non-empty template must render against
// the sample context and produce a parseable document for its format.
func ValidateClientTemplate(format ClientTemplateFormat, text string) error {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	_, err := RenderClientTemplate(format, text, SampleClientTemplateContext(format))
	return err
}

// GetSubClashTemplate returns the global Clash client template ("" = built-in).
func (s *SettingService) GetSubClashTemplate() (string, error) {
	return s.getString("subClashTemplate")
}

// GetSubSingboxTemplate returns the global sing-box client template ("" = built-in).
func (s *SettingService) GetSubSingboxTemplate() (string, error) {
	return s.getString("subSingboxTemplate")
}

// GetSubJsonTemplate returns the global Xray-JSON client template ("" = built-in).
func (s *SettingService) GetSubJsonTemplate() (string, error) {
	return s.getString("subJsonTemplate")
}
